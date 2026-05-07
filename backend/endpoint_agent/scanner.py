"""
scanner.py — orchestrates collection + all LLM analysis passes
"""
from __future__ import annotations
import asyncio, logging
from datetime import datetime, timezone
from typing import Optional

from .connector    import EndpointConnector
from .analysis_bot import (
    ANALYSIS_DOMAINS,
    EndpointAnalysisReport, DomainFinding,
    analyse_domain, analyse_malware, analyse_attack,
    analyse_process_tree, analyse_ghidra, analyse_volatility, synthesise_report,
)

logger = logging.getLogger(__name__)


async def scan_endpoint(config: dict,
                        decision_bot_ctx: dict = {},
                        progress_cb=None) -> EndpointAnalysisReport:
    """
    Full endpoint scan with optional Decision Bot context.

    Parameters
    ----------
    config : dict
        host, os_type, auth, port, timeout
    decision_bot_ctx : dict
        Output from Decision Bot (verdict, mitre_ttps, src_ip, domain,
        file_hash, command_line, attack_narrative, kill_chain_stage, etc.)
        Injected into every LLM analysis call for correlated findings.
    progress_cb : async callable(step, pct), optional
    """
    host      = config.get("host", "localhost")
    os_type   = config.get("os_type", "linux").lower()
    scan_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    async def _prog(step: str, pct: int):
        logger.info("[%d%%] %s", pct, step)
        if progress_cb:
            try: await progress_cb(step, pct)
            except Exception: pass

    # ── 1. Connect ─────────────────────────────────────────────────────────
    await _prog("Connecting to endpoint…", 5)
    try:
        conn = EndpointConnector.from_config(config)
        conn.connect()
    except Exception as exc:
        return EndpointAnalysisReport(
            host=host, os_type=os_type, scan_time=scan_time,
            overall_risk="UNKNOWN",
            executive_summary=f"Connection failed: {exc}",
            decision_bot_context=decision_bot_ctx,
            error=str(exc),
        )

    # ── 2. Collect ─────────────────────────────────────────────────────────
    await _prog("Collecting telemetry from endpoint…", 15)
    telemetry = {}
    try:
        if os_type == "windows":
            from ..collectors.windows_collector import WindowsCollector
            collector = WindowsCollector(conn)
        else:
            from ..collectors.linux_collector import LinuxCollector
            collector = LinuxCollector(conn)

        loop      = asyncio.get_running_loop()
        telemetry = await loop.run_in_executor(None, collector.collect_all)
        await _prog(f"Telemetry collected — {len(telemetry)} domains", 35)
    except Exception as exc:
        logger.error("Collection failed: %s", exc)
        return EndpointAnalysisReport(
            host=host, os_type=os_type, scan_time=scan_time,
            overall_risk="UNKNOWN",
            executive_summary=f"Collection failed: {exc}",
            decision_bot_context=decision_bot_ctx,
            error=str(exc),
        )
    finally:
        conn.close()

    # ── 3. Domain analyses (concurrent) ────────────────────────────────────
    await _prog("Running LLM domain analysis…", 38)

    async def _domain(idx, domain, hint):
        pct = 38 + int((idx / len(ANALYSIS_DOMAINS)) * 22)
        await _prog(f"Analysing {domain}…", pct)
        return await analyse_domain(domain, hint, telemetry, decision_bot_ctx)

    dom_results = await asyncio.gather(
        *[_domain(i, d, h) for i, (d, h) in enumerate(ANALYSIS_DOMAINS)],
        return_exceptions=True,
    )
    domain_reports: list[DomainFinding] = []
    for (domain, _), result in zip(ANALYSIS_DOMAINS, dom_results):
        if isinstance(result, Exception):
            domain_reports.append(DomainFinding(
                domain=domain, risk_level="UNKNOWN", findings=[],
                summary="Analysis failed", error=str(result),
            ))
        else:
            domain_reports.append(result)

    # ── 4. Specialised analyses (concurrent) ───────────────────────────────
    await _prog("Identifying malware, attack type, process tree…", 62)

    malware_task  = analyse_malware(domain_reports, telemetry, decision_bot_ctx)
    proc_task     = analyse_process_tree(telemetry, decision_bot_ctx)
    mal_r, proc_r = await asyncio.gather(malware_task, proc_task, return_exceptions=True)

    if isinstance(mal_r,  Exception):
        from .analysis_bot import MalwareReport
        mal_r  = MalwareReport(summary="Failed", error=str(mal_r))
    if isinstance(proc_r, Exception):
        from .analysis_bot import ProcessTreeReport
        proc_r = ProcessTreeReport(summary="Failed", error=str(proc_r))

    try:
        ghidra_r = await analyse_ghidra(telemetry, mal_r, decision_bot_ctx)
    except Exception as exc:
        from .analysis_bot import GhidraReport
        ghidra_r = GhidraReport(summary="Failed", error=str(exc))

    try:
        vol_r = await analyse_volatility(os_type, telemetry, decision_bot_ctx)
    except Exception as exc:
        from .analysis_bot import VolatilityReport
        vol_r = VolatilityReport(summary="Failed", error=str(exc))

    # ── 5. Attack classification (needs malware results) ───────────────────
    await _prog("Classifying attack…", 75)
    try:
        att_r = await analyse_attack(domain_reports, mal_r, decision_bot_ctx)
    except Exception as exc:
        from .analysis_bot import AttackReport
        att_r = AttackReport(summary="Failed", error=str(exc))

    # ── 6. Final synthesis ─────────────────────────────────────────────────
    await _prog("Synthesising final report…", 88)
    report = await synthesise_report(
        host, os_type, scan_time,
        domain_reports, mal_r, att_r, proc_r,
        ghidra_r, vol_r, decision_bot_ctx, telemetry,
    )

    await _prog("Scan complete", 100)
    return report