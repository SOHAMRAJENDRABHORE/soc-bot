"""
main.py — Analysis Bot API Server
──────────────────────────────────
Production-ready REST API for endpoint analysis.
Provides endpoints for scanning, results retrieval, and status monitoring.
"""
import asyncio
import json
import logging
import os
from datetime import datetime, timezone
from typing import Optional
from dataclasses import asdict

from dotenv import load_dotenv
import uvicorn
from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel

from backend.logging_config import configure_logging
from backend.endpoint_agent.scanner import scan_endpoint
from backend.endpoint_agent.connector import EndpointConnector

# ─── Load environment variables ────────────────────────────────────────────
load_dotenv()

# ─── Configuration ────────────────────────────────────────────────────────

configure_logging()
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Analysis Bot API",
    description="Endpoint forensics and malware analysis via LLM",
    version="1.0.0",
)

# In-memory store for scan results (in production, use database)
scan_results = {}


# ─── Request/Response Models ──────────────────────────────────────────────

class EndpointConfig(BaseModel):
    """Endpoint connection configuration."""

    host: str
    os_type: str = "linux"  # linux, windows, local
    port: Optional[int] = None
    username: Optional[str] = None
    password: Optional[str] = None
    auth: str = "password"  # password, key, ntlm
    key_path: Optional[str] = None
    key_passphrase: Optional[str] = None
    use_ssl: bool = False
    timeout: int = 20


class DecisionBotContext(BaseModel):
    """Context from Decision Bot for analysis correlation."""

    verdict: Optional[str] = None
    confidence_pct: Optional[int] = None
    attack_narrative: Optional[str] = None
    mitre_ttps: Optional[list[str]] = None
    src_ip: Optional[str] = None
    domain: Optional[str] = None
    file_hash: Optional[str] = None
    command_line: Optional[str] = None
    kill_chain_stage: Optional[str] = None


class ScanRequest(BaseModel):
    """Request to scan an endpoint."""

    endpoint: EndpointConfig
    decision_bot_context: Optional[DecisionBotContext] = None


class ScanResponse(BaseModel):
    """Response containing scan ID and status."""

    scan_id: str
    status: str
    message: str


class ScanStatus(BaseModel):
    """Status of an active scan."""

    scan_id: str
    status: str  # pending, running, completed, failed
    started_at: str
    progress_pct: Optional[int] = None
    current_step: Optional[str] = None
    result: Optional[dict] = None
    error: Optional[str] = None


# ─── Background Scan Tracking ─────────────────────────────────────────────

class ScanTracker:
    def __init__(self, scan_id: str):
        self.scan_id = scan_id
        self.status = "pending"
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.progress_pct = 0
        self.current_step = None
        self.result = None
        self.error = None

    async def progress_callback(self, step: str, pct: int):
        """Called by scanner to report progress."""
        self.current_step = step
        self.progress_pct = pct
        logger.info(f"[{self.scan_id}] {pct}% - {step}")


async def scan_endpoint_bg(
    scan_id: str,
    config: dict,
    decision_bot_ctx: dict,
):
    """Run scan in background and store result."""
    tracker = scan_results[scan_id]
    tracker.status = "running"

    try:
        logger.info(f"Starting scan {scan_id}")
        report = await scan_endpoint(config, decision_bot_ctx, tracker.progress_callback)

        # Convert report to dict
        result_dict = {
            "host": report.host,
            "os_type": report.os_type,
            "scan_time": report.scan_time,
            "overall_risk": report.overall_risk,
            "compromise_likelihood": report.compromise_likelihood,
            "active_threat": report.active_threat,
            "threat_type": report.threat_type,
            "attack_stage": report.attack_stage,
            "executive_summary": report.executive_summary,
            "key_findings": report.key_findings,
            "mitre_ttps": report.mitre_ttps,
            "immediate_actions": report.immediate_actions,
            "iocs_found": report.iocs_found,
            "recommended_verdict": report.recommended_verdict,
            "remediation_steps": report.remediation_steps,
            "domain_reports": [
                {
                    "domain": d.domain,
                    "risk_level": d.risk_level,
                    "findings": d.findings,
                    "summary": d.summary,
                }
                for d in report.domain_reports
            ],
            "malware_report": {
                "malware_detected": report.malware_report.malware_detected,
                "malware_families": report.malware_report.malware_families,
                "tools_identified": report.malware_report.tools_identified,
                "packed_or_obfuscated": report.malware_report.packed_or_obfuscated,
                "obfuscation_techniques": report.malware_report.obfuscation_techniques,
                "summary": report.malware_report.summary,
            },
            "attack_report": {
                "attack_type": report.attack_report.attack_type,
                "threat_actor_profile": report.attack_report.threat_actor_profile,
                "kill_chain_stages_completed": report.attack_report.kill_chain_stages_completed,
                "current_stage": report.attack_report.current_stage,
                "dwell_time_estimate": report.attack_report.dwell_time_estimate,
                "lateral_movement_detected": report.attack_report.lateral_movement_detected,
                "data_exfiltration_risk": report.attack_report.data_exfiltration_risk,
                "attack_vector": report.attack_report.attack_vector,
                "full_mitre_ttps": report.attack_report.full_mitre_ttps,
                "campaign_indicators": report.attack_report.campaign_indicators,
                "summary": report.attack_report.summary,
            },
            "process_tree_report": {
                "process_tree": report.process_tree_report.process_tree,
                "suspicious_chains": report.process_tree_report.suspicious_chains,
                "injected_processes": report.process_tree_report.injected_processes,
                "hollow_processes": report.process_tree_report.hollow_processes,
                "summary": report.process_tree_report.summary,
            },
            "ghidra_report": {
                "enabled": report.ghidra_report.enabled,
                "configured": report.ghidra_report.configured,
                "candidate_files": report.ghidra_report.candidate_files,
                "analyzed_files": report.ghidra_report.analyzed_files,
                "summary": report.ghidra_report.summary,
                "recommendations": report.ghidra_report.recommendations,
                "error": report.ghidra_report.error,
            },
            "volatility_report": {
                "enabled": report.volatility_report.enabled,
                "configured": report.volatility_report.configured,
                "memory_dump_path": report.volatility_report.memory_dump_path,
                "candidate_dumps": report.volatility_report.candidate_dumps,
                "plugin_results": report.volatility_report.plugin_results,
                "summary": report.volatility_report.summary,
                "recommendations": report.volatility_report.recommendations,
                "error": report.volatility_report.error,
            },
        }

        tracker.result = result_dict
        tracker.status = "completed"
        tracker.progress_pct = 100
        logger.info(f"Scan {scan_id} completed: {report.overall_risk}")

    except Exception as exc:
        logger.error(f"Scan {scan_id} failed: {exc}", exc_info=True)
        tracker.error = str(exc)
        tracker.status = "failed"


# ─── API Endpoints ────────────────────────────────────────────────────────


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "ok", "service": "analysis-bot"}


@app.get("/endpoint/test-connection")
async def test_endpoint_connection(
    host: str,
    os_type: str = "local",
    port: int = None,
    username: str = None,
    password: str = None,
):
    """Test connection to an endpoint."""
    try:
        config = {
            "host": host,
            "os_type": os_type,
            "timeout": 10,
        }
        if port:
            config["port"] = port
        if username:
            config["username"] = username
        if password:
            config["password"] = password

        conn = EndpointConnector.from_config(config)
        conn.connect()
        result = conn.run("echo 'Connected successfully'")
        conn.close()

        return {"status": "ok", "output": result.stdout}
    except Exception as exc:
        logger.error(f"Connection test failed: {exc}")
        return {"status": "failed", "error": str(exc)}


@app.post("/endpoint/scan")
async def scan_endpoint_sync(req: ScanRequest):
    """
    Synchronous endpoint scan (direct, not queued).
    Runs the full analysis pipeline and returns result immediately.
    """
    try:
        config = req.endpoint.model_dump(exclude_none=True)
        ctx = (
            req.decision_bot_context.model_dump(exclude_none=True)
            if req.decision_bot_context
            else {}
        )

        # Run scan directly
        result = await scan_endpoint(config, ctx)

        # Convert dataclass to dict recursively
        def convert_to_dict(obj):
            if hasattr(obj, '__dataclass_fields__'):
                result = {}
                for field in obj.__dataclass_fields__:
                    val = getattr(obj, field)
                    result[field] = convert_to_dict(val)
                return result
            elif isinstance(obj, list):
                return [convert_to_dict(item) for item in obj]
            elif isinstance(obj, dict):
                return {k: convert_to_dict(v) for k, v in obj.items()}
            else:
                return obj
        
        result_dict = convert_to_dict(result)
        return result_dict

    except Exception as exc:
        logger.error(f"Sync scan failed: {exc}", exc_info=True)
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/scan", response_model=ScanResponse)
async def start_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    """
    Start an endpoint scan.

    Returns a scan_id for polling results.
    """
    try:
        # Generate scan ID
        scan_id = f"scan_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{os.urandom(4).hex()}"

        # Create tracker
        scan_results[scan_id] = ScanTracker(scan_id)

        # Convert config and context to dicts
        config = req.endpoint.model_dump(exclude_none=True)
        ctx = (
            req.decision_bot_context.model_dump(exclude_none=True)
            if req.decision_bot_context
            else {}
        )

        # Schedule background scan
        background_tasks.add_task(scan_endpoint_bg, scan_id, config, ctx)

        logger.info(f"Queued scan {scan_id} for {config.get('host')}")
        return ScanResponse(
            scan_id=scan_id,
            status="queued",
            message=f"Scan scheduled. Poll /scan/{scan_id}/status for progress.",
        )

    except Exception as exc:
        logger.error(f"Failed to start scan: {exc}", exc_info=True)
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/scan/{scan_id}/status", response_model=ScanStatus)
async def get_scan_status(scan_id: str):
    """Get status of an active or completed scan."""
    if scan_id not in scan_results:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    tracker = scan_results[scan_id]
    return ScanStatus(
        scan_id=scan_id,
        status=tracker.status,
        started_at=tracker.started_at,
        progress_pct=tracker.progress_pct,
        current_step=tracker.current_step,
        result=tracker.result,
        error=tracker.error,
    )


@app.get("/scan/{scan_id}/result")
async def get_scan_result(scan_id: str):
    """Get full result of a completed scan."""
    if scan_id not in scan_results:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    tracker = scan_results[scan_id]
    if tracker.status != "completed":
        raise HTTPException(
            status_code=400, detail=f"Scan still {tracker.status}, not yet complete"
        )

    return tracker.result


@app.get("/scan/{scan_id}/report")
async def get_scan_report(scan_id: str):
    """Get formatted report (executive summary)."""
    if scan_id not in scan_results:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    tracker = scan_results[scan_id]
    if not tracker.result:
        raise HTTPException(status_code=400, detail="No result available yet")

    result = tracker.result
    return {
        "host": result["host"],
        "os_type": result["os_type"],
        "scan_time": result["scan_time"],
        "overall_risk": result["overall_risk"],
        "compromise_likelihood": result["compromise_likelihood"],
        "active_threat": result["active_threat"],
        "threat_type": result["threat_type"],
        "executive_summary": result["executive_summary"],
        "key_findings": result["key_findings"],
        "immediate_actions": result["immediate_actions"],
        "recommended_verdict": result["recommended_verdict"],
        "remediation_steps": result["remediation_steps"],
    }


@app.get("/scans")
async def list_scans():
    """List all scans (scan IDs and their status)."""
    return [
        {
            "scan_id": scan_id,
            "status": tracker.status,
            "started_at": tracker.started_at,
            "progress_pct": tracker.progress_pct,
        }
        for scan_id, tracker in scan_results.items()
    ]


# ─── CLI Interface ────────────────────────────────────────────────────────


def run_cli():
    """CLI interface for local scans."""
    import sys
    import argparse

    parser = argparse.ArgumentParser(
        description="Analysis Bot — Endpoint Forensics & Malware Detection"
    )
    parser.add_argument("--host", required=True, help="Target host/IP")
    parser.add_argument("--os", default="linux", help="OS type: linux, windows, local")
    parser.add_argument("--port", type=int, help="Connection port")
    parser.add_argument("--username", help="Username for connection")
    parser.add_argument("--password", help="Password for connection")
    parser.add_argument("--key-path", help="SSH key path (if using key auth)")
    parser.add_argument("--auth", default="password", help="Auth type: password, key")
    parser.add_argument(
        "--skip-browser", action="store_true", help="Don't open results in browser"
    )
    parser.add_argument(
        "--show-raw-telemetry", action="store_true", help="Include raw telemetry in output"
    )

    args = parser.parse_args(sys.argv[2:])

    config = {
        "host": args.host,
        "os_type": args.os,
        "auth": args.auth,
    }
    if args.port:
        config["port"] = args.port
    if args.username:
        config["username"] = args.username
    if args.password:
        config["password"] = args.password
    if args.key_path:
        config["key_path"] = args.key_path

    logger.info(f"Starting scan of {args.host}...")

    try:
        report = asyncio.run(scan_endpoint(config, {}))

        # Print summary
        print("\n" + "=" * 80)
        print(f"ENDPOINT ANALYSIS REPORT — {report.host}")
        print("=" * 80)
        print(f"Overall Risk: {report.overall_risk}")
        print(f"Compromise Likelihood: {report.compromise_likelihood}%")
        print(f"Active Threat: {report.active_threat}")
        print(f"Threat Type: {report.threat_type}")
        print(f"\nExecutive Summary:\n{report.executive_summary}\n")

        if report.key_findings:
            print("Key Findings:")
            for i, finding in enumerate(report.key_findings, 1):
                print(f"  {i}. {finding}")

        if report.immediate_actions:
            print("\nImmediate Actions:")
            for i, action in enumerate(report.immediate_actions, 1):
                print(f"  {i}. {action}")

        if report.recommended_verdict:
            print(f"\nRecommended Verdict: {report.recommended_verdict}")

        # Save detailed report to JSON
        report_path = f"scan_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
        report_dict = {
            "host": report.host,
            "os_type": report.os_type,
            "scan_time": report.scan_time,
            "overall_risk": report.overall_risk,
            "compromise_likelihood": report.compromise_likelihood,
            "active_threat": report.active_threat,
            "threat_type": report.threat_type,
            "attack_stage": report.attack_stage,
            "executive_summary": report.executive_summary,
            "key_findings": report.key_findings,
            "mitre_ttps": report.mitre_ttps,
            "immediate_actions": report.immediate_actions,
            "remediation_steps": report.remediation_steps,
            "iocs_found": report.iocs_found,
        }
        with open(report_path, "w") as f:
            json.dump(report_dict, f, indent=2)
        print(f"\nFull report saved to: {report_path}")
        print("=" * 80)

    except Exception as exc:
        logger.error(f"Scan failed: {exc}", exc_info=True)
        sys.exit(1)


# ─── Server Startup ───────────────────────────────────────────────────────


def run_server():
    """Run REST API server."""
    host = os.getenv("API_HOST", "0.0.0.0")
    port = int(os.getenv("API_PORT", 8000))
    debug = os.getenv("API_DEBUG", "false").lower() == "true"

    logger.info(f"Starting Analysis Bot API on {host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "cli":
        run_cli()
    else:
        run_server()
