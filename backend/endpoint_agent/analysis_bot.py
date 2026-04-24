"""
analysis_bot.py
───────────────
LLM analysis layer for endpoint forensics.

Key capabilities added:
  1. Decision Bot context injection — takes verdict/IOCs/TTPs from Bot-1 and feeds them
     as enriched context into every domain analysis, making findings correlated.
  2. Malware identification — dedicated GPT call identifies malware family, variant,
     capabilities, and known indicators.
  3. Attack classification — dedicated GPT call classifies attack type, campaign,
     threat actor profile, and full kill chain mapping.
  4. Process tree analysis — dedicated GPT call builds a human-readable suspicious
     process tree with parent→child relationships and annotates each node.
  5. All 8 domain analyses run concurrently, then a synthesis call combines them.
"""
from __future__ import annotations

from dotenv import load_dotenv
load_dotenv()  # Load environment variables from .env before anything else

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

AZURE_KEY        = os.getenv("AZURE_OPENAI_KEY", "")
AZURE_ENDPOINT   = os.getenv("AZURE_OPENAI_ENDPOINT", "").rstrip("/")
AZURE_DEPLOYMENT = os.getenv("AZURE_OPENAI_DEPLOYMENT", "gpt-4o-mini")
AZURE_API_VER    = os.getenv("AZURE_OPENAI_API_VERSION", "2024-02-01")

# ── Domain analysis config ─────────────────────────────────────────────────────
ANALYSIS_DOMAINS = [
    ("processes",  "Identify malicious processes: unsigned binaries, processes in temp/appdata, suspicious parent-child relationships, deleted executables, encoded command lines, injected processes."),
    ("network",    "Identify C2 communication: unusual listening ports, connections to public IPs, beaconing patterns, DNS tunnelling, unexpected protocols."),
    ("autostart",  "Identify persistence: registry run keys, scheduled tasks, services, startup folders, WMI subscriptions, cron jobs. Flag anything not from a known vendor."),
    ("users",      "Identify privilege abuse: UID0 accounts, password-less accounts, new admin accounts, unusual logins, brute force evidence, credential dumping indicators."),
    ("files",      "Identify malicious files: executables in temp/appdata/public, recently modified system binaries, double-extension files, packed/obfuscated scripts, hidden files."),
    ("logs",       "Identify attack evidence in logs: auth failures, privilege escalation, cleared logs, encoded PowerShell, lateral movement, credential access commands."),
    ("config",     "Identify security weakening: disabled AV/EDR, modified firewall rules, weakened LSA config, AMSI bypass indicators, sudoers abuse, kernel parameter changes."),
    ("software",   "Identify malicious software: hack tools, remote access tools, miners, recently installed suspicious packages, unsigned drivers, known malware names."),
]

# ── System prompts ─────────────────────────────────────────────────────────────

_DOMAIN_SYSTEM = """You are a senior endpoint forensics analyst with malware reverse engineering expertise.
Analyse the telemetry and return ONLY valid JSON — no markdown, no text outside the JSON object.

{context_block}

Return this exact structure:
{{
  "domain": "<domain name>",
  "risk_level": "CRITICAL|HIGH|MEDIUM|LOW|CLEAN",
  "findings": [
    {{
      "title": "<short title>",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
      "detail": "<what was found, why suspicious, correlation to known attack patterns>",
      "evidence": "<exact command output / path / value from the data>",
      "mitre_ttp": "<ATT&CK ID e.g. T1059.001 or null>",
      "recommendation": "<specific immediate action>"
    }}
  ],
  "summary": "<2-3 sentence summary>"
}}
If nothing suspicious found: findings=[] and risk_level=CLEAN."""

_MALWARE_SYSTEM = """You are a malware analyst. Given endpoint forensic evidence, identify malware present on the system.
Return ONLY valid JSON:
{{
  "malware_detected": <true|false>,
  "malware_families": [
    {{
      "name": "<malware family name e.g. Cobalt Strike, Mimikatz, Ryuk, Agent Tesla>",
      "confidence": <0-100>,
      "variant": "<variant or version if identifiable, else null>",
      "type": "RAT|Backdoor|Ransomware|Cryptominer|Rootkit|Keylogger|Infostealer|Loader|Dropper|Wiper|Botnet|Exploit|Tool",
      "evidence": ["<indicator 1>", "<indicator 2>"],
      "capabilities": ["<capability 1>", "<capability 2>"],
      "iocs": {{
        "files": [], "registry": [], "network": [], "mutexes": [], "hashes": []
      }}
    }}
  ],
  "tools_identified": ["<tool name e.g. psexec, mimikatz, netcat>"],
  "packed_or_obfuscated": <true|false>,
  "obfuscation_techniques": ["<technique e.g. base64 encoding, XOR, reflective DLL loading>"],
  "summary": "<3-4 sentence malware analysis summary>"
}}"""

_ATTACK_SYSTEM = """You are a threat intelligence analyst. Given endpoint forensic evidence and malware findings,
classify the attack and map it fully to MITRE ATT&CK.
Return ONLY valid JSON:
{{
  "attack_type": "<e.g. Ransomware|APT|Cryptomining|BEC|Supply Chain|Insider Threat|Phishing|Exploitation|Unknown>",
  "threat_actor_profile": {{
    "sophistication": "Nation-State|Advanced|Intermediate|Basic|Script Kiddie",
    "motivation": "Financial|Espionage|Sabotage|Hacktivism|Unknown",
    "likely_group": "<APT group name if identifiable e.g. APT29, FIN7, Lazarus, or Unknown>",
    "ttps_match": "<explanation of why this group matches>"
  }},
  "kill_chain_stages_completed": [
    {{
      "stage": "<Reconnaissance|Weaponization|Delivery|Exploitation|Installation|C2|Actions on Objectives>",
      "evidence": "<what on the endpoint proves this stage occurred>",
      "mitre_techniques": ["T1xxx", ...]
    }}
  ],
  "current_stage": "<current most advanced kill chain stage>",
  "dwell_time_estimate": "<estimated time attacker has been present e.g. hours, days, weeks>",
  "lateral_movement_detected": <true|false>,
  "data_exfiltration_risk": "HIGH|MEDIUM|LOW|NONE",
  "attack_vector": "<initial access method e.g. Phishing, Exploitation of public-facing app, Supply chain>",
  "full_mitre_ttps": ["T1059.001", ...],
  "campaign_indicators": ["<indicator that links to known campaign>"],
  "summary": "<4-5 sentence attack analysis>"
}}"""

_PROCESS_TREE_SYSTEM = """You are a process forensics specialist. Given process listing data from an endpoint,
build a human-readable suspicious process tree and annotate each suspicious node.
Return ONLY valid JSON:
{{
  "process_tree": [
    {{
      "pid": <int or null>,
      "name": "<process name>",
      "path": "<full path or null>",
      "cmdline": "<command line or null>",
      "parent_pid": <int or null>,
      "parent_name": "<parent process name or null>",
      "owner": "<user running the process or null>",
      "suspicious": <true|false>,
      "suspicion_reason": "<why this is suspicious or null>",
      "mitre_ttp": "<T-code or null>",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW|BENIGN",
      "children": []
    }}
  ],
  "suspicious_chains": [
    {{
      "chain": "<parent → child → grandchild e.g. winword.exe → cmd.exe → powershell.exe>",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "explanation": "<why this chain is suspicious>",
      "mitre_ttp": "<T-code>"
    }}
  ],
  "injected_processes": ["<process name and PID>"],
  "hollow_processes": ["<process name and PID>"],
  "summary": "<2-3 sentence process tree summary>"
}}"""

_SYNTHESIS_SYSTEM = """You are a chief incident responder synthesising all endpoint forensic findings.
You have domain findings, malware analysis, attack classification, and process tree data.
Return ONLY valid JSON:
{{
  "overall_risk": "CRITICAL|HIGH|MEDIUM|LOW|CLEAN",
  "compromise_likelihood": <0-100>,
  "active_threat": <true|false>,
  "threat_type": "<Ransomware|APT|Cryptominer|Backdoor|Insider Threat|Phishing|Clean|Unknown>",
  "attack_stage": "<current kill chain stage>",
  "executive_summary": "<5-6 sentence plain-English summary: what happened, how attacker got in, what they did, current risk, what to do now>",
  "key_findings": ["<critical finding 1>", "<critical finding 2>", ...],
  "mitre_ttps": ["T1059.001", ...],
  "immediate_actions": [
    "<specific action 1 — be concrete e.g. 'Kill PID 4821 (svchost32.exe in Temp)'>",
    "<specific action 2>"
  ],
  "iocs_found": {{
    "ips": [], "domains": [], "hashes": [], "files": [], "registry_keys": [], "mutexes": []
  }},
  "recommended_verdict": "ISOLATE|INVESTIGATE|MONITOR|CLEAN",
  "remediation_steps": [
    "<step 1>", "<step 2>"
  ]
}}"""


# ── Output dataclasses ────────────────────────────────────────────────────────

@dataclass
class DomainFinding:
    domain:     str
    risk_level: str
    findings:   list[dict]
    summary:    str
    raw:        str = ""
    error:      Optional[str] = None


@dataclass
class MalwareReport:
    malware_detected:        bool             = False
    malware_families:        list[dict]       = field(default_factory=list)
    tools_identified:        list[str]        = field(default_factory=list)
    packed_or_obfuscated:    bool             = False
    obfuscation_techniques:  list[str]        = field(default_factory=list)
    summary:                 str              = ""
    error:                   Optional[str]    = None


@dataclass
class AttackReport:
    attack_type:                  str              = "Unknown"
    threat_actor_profile:         dict             = field(default_factory=dict)
    kill_chain_stages_completed:  list[dict]       = field(default_factory=list)
    current_stage:                str              = "Unknown"
    dwell_time_estimate:          str              = "Unknown"
    lateral_movement_detected:    bool             = False
    data_exfiltration_risk:       str              = "UNKNOWN"
    attack_vector:                str              = "Unknown"
    full_mitre_ttps:              list[str]        = field(default_factory=list)
    campaign_indicators:          list[str]        = field(default_factory=list)
    summary:                      str              = ""
    error:                        Optional[str]    = None


@dataclass
class ProcessTreeReport:
    process_tree:       list[dict]      = field(default_factory=list)
    suspicious_chains:  list[dict]      = field(default_factory=list)
    injected_processes: list[str]       = field(default_factory=list)
    hollow_processes:   list[str]       = field(default_factory=list)
    summary:            str             = ""
    error:              Optional[str]   = None


@dataclass
class EndpointAnalysisReport:
    host:                  str
    os_type:               str
    scan_time:             str
    overall_risk:          str                  = "UNKNOWN"
    compromise_likelihood: int                  = 0
    active_threat:         bool                 = False
    threat_type:           str                  = "Unknown"
    attack_stage:          str                  = "Unknown"
    executive_summary:     str                  = ""
    key_findings:          list[str]            = field(default_factory=list)
    mitre_ttps:            list[str]            = field(default_factory=list)
    immediate_actions:     list[str]            = field(default_factory=list)
    iocs_found:            dict                 = field(default_factory=dict)
    recommended_verdict:   str                  = "INVESTIGATE"
    remediation_steps:     list[str]            = field(default_factory=list)
    domain_reports:        list[DomainFinding]  = field(default_factory=list)
    malware_report:        MalwareReport        = field(default_factory=MalwareReport)
    attack_report:         AttackReport         = field(default_factory=AttackReport)
    process_tree_report:   ProcessTreeReport    = field(default_factory=ProcessTreeReport)
    decision_bot_context:  dict                 = field(default_factory=dict)
    raw_telemetry:         dict                 = field(default_factory=dict)
    error:                 Optional[str]        = None


# ── Azure OpenAI caller ───────────────────────────────────────────────────────

async def _call_azure(system: str, user_content: str, max_tokens: int = 1000) -> str:
    import aiohttp
    if not AZURE_KEY or not AZURE_ENDPOINT:
        raise ValueError("Azure OpenAI not configured — set AZURE_OPENAI_KEY and AZURE_OPENAI_ENDPOINT in .env")
    url = f"{AZURE_ENDPOINT}/openai/deployments/{AZURE_DEPLOYMENT}/chat/completions?api-version={AZURE_API_VER}"
    payload = {
        "messages": [
            {"role": "system", "content": system},
            {"role": "user",   "content": user_content},
        ],
        "temperature": 0.1,
        "max_tokens":  max_tokens,
        "response_format": {"type": "json_object"},
    }
    headers = {"api-key": AZURE_KEY, "Content-Type": "application/json"}
    async with aiohttp.ClientSession() as s:
        async with s.post(url, json=payload, headers=headers,
                          timeout=aiohttp.ClientTimeout(total=45)) as r:
            r.raise_for_status()
            data = await r.json()
    return data["choices"][0]["message"]["content"]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _truncate(text: str, max_chars: int = 6000) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"\n... [truncated {len(text)-max_chars} chars]"


def _build_context_block(decision_bot_ctx: dict) -> str:
    """Build a context injection string from Decision Bot output."""
    if not decision_bot_ctx:
        return ""
    parts = ["DECISION BOT CONTEXT (from prior alert triage — use this to focus your analysis):"]
    if decision_bot_ctx.get("verdict"):
        parts.append(f"  Prior verdict: {decision_bot_ctx['verdict']} (confidence {decision_bot_ctx.get('confidence_pct',0)}%)")
    if decision_bot_ctx.get("attack_narrative"):
        parts.append(f"  Alert narrative: {decision_bot_ctx['attack_narrative'][:300]}")
    if decision_bot_ctx.get("mitre_ttps"):
        parts.append(f"  Known TTPs: {', '.join(decision_bot_ctx['mitre_ttps'])}")
    if decision_bot_ctx.get("src_ip"):
        parts.append(f"  Suspicious IP seen: {decision_bot_ctx['src_ip']}")
    if decision_bot_ctx.get("domain"):
        parts.append(f"  Suspicious domain seen: {decision_bot_ctx['domain']}")
    if decision_bot_ctx.get("file_hash"):
        parts.append(f"  Suspicious hash seen: {decision_bot_ctx['file_hash']}")
    if decision_bot_ctx.get("command_line"):
        parts.append(f"  Suspicious command seen: {decision_bot_ctx['command_line'][:200]}")
    if decision_bot_ctx.get("kill_chain_stage"):
        parts.append(f"  Kill chain stage from alert: {decision_bot_ctx['kill_chain_stage']}")
    return "\n".join(parts)


def _extract_domain_data(telemetry: dict, domain: str) -> str:
    domain_keys = {
        "processes": ["processes", "open_files"],
        "network":   ["network", "listening_ports", "established_conns",
                      "dns_cache", "dns_resolv"],
        "autostart": ["autostart", "cron_jobs", "scheduled_tasks",
                      "registry_run_keys", "wmi_subscriptions", "services"],
        "users":     ["users", "logged_in", "sudoers", "ssh_keys"],
        "files":     ["suspicious_files", "recent_files",
                      "suid_binaries", "setuid_check"],
        "logs":      ["auth_log", "syslog", "bash_history",
                      "event_logs", "security_log", "powershell_log"],
        "config":    ["firewall", "iptables", "kernel_params", "env_vars",
                      "hosts_file", "amsi_providers", "lsa_providers", "defender_status"],
        "software":  ["services", "installed_software", "package_audit",
                      "drivers", "loaded_modules", "patches"],
    }
    keys  = domain_keys.get(domain, [])
    parts = []
    for k in keys:
        val = telemetry.get(k)
        if not val:
            continue
        if isinstance(val, dict):
            for sk, sv in val.items():
                if sv and str(sv).strip():
                    parts.append(f"[{k}.{sk}]\n{sv}")
        elif isinstance(val, str) and val.strip():
            parts.append(f"[{k}]\n{val}")
    return _truncate("\n\n".join(parts)) if parts else ""


def _extract_process_data(telemetry: dict) -> str:
    """Pull all process-related telemetry into one string for process tree analysis."""
    parts = []
    proc = telemetry.get("processes", {})
    if isinstance(proc, dict):
        for k, v in proc.items():
            if v and str(v).strip():
                parts.append(f"[processes.{k}]\n{v}")
    elif isinstance(proc, str) and proc.strip():
        parts.append(f"[processes]\n{proc}")

    for extra_key in ["open_files", "established_conns", "listening_ports"]:
        val = telemetry.get(extra_key, "")
        if val and str(val).strip():
            parts.append(f"[{extra_key}]\n{val}")
    return _truncate("\n\n".join(parts), max_chars=7000) if parts else ""


def _build_malware_input(domain_reports: list[DomainFinding],
                          telemetry: dict,
                          decision_bot_ctx: dict) -> str:
    """Assemble evidence for malware identification call."""
    parts = []
    ctx = _build_context_block(decision_bot_ctx)
    if ctx:
        parts.append(ctx)

    # High-value telemetry for malware detection
    for key in ["processes", "suspicious_files", "recent_files", "autostart",
                "bash_history", "powershell_log", "loaded_modules", "services"]:
        val = telemetry.get(key, "")
        if isinstance(val, dict):
            flat = "\n".join(str(v) for v in val.values() if v)[:1500]
            if flat: parts.append(f"[{key}]\n{flat}")
        elif val and str(val).strip():
            parts.append(f"[{key}]\n{str(val)[:1500]}")

    # High/critical findings from domain reports
    for dr in domain_reports:
        for f in dr.findings:
            if f.get("severity") in ("CRITICAL", "HIGH"):
                parts.append(f"[FINDING:{dr.domain}] {f.get('title')}: {f.get('evidence','')[:200]}")

    return _truncate("\n\n".join(parts), max_chars=7000)


def _build_attack_input(domain_reports: list[DomainFinding],
                         malware_report: MalwareReport,
                         decision_bot_ctx: dict) -> str:
    """Assemble evidence for attack classification call."""
    parts = []
    ctx = _build_context_block(decision_bot_ctx)
    if ctx:
        parts.append(ctx)

    if malware_report.malware_families:
        parts.append(f"MALWARE IDENTIFIED: {json.dumps([m['name'] for m in malware_report.malware_families])}")
    if malware_report.tools_identified:
        parts.append(f"TOOLS IDENTIFIED: {', '.join(malware_report.tools_identified)}")
    parts.append(f"OBFUSCATION: {malware_report.packed_or_obfuscated}")

    for dr in domain_reports:
        parts.append(f"\nDOMAIN {dr.domain.upper()} — {dr.risk_level}: {dr.summary}")
        for f in sorted(dr.findings, key=lambda x: {"CRITICAL":0,"HIGH":1,"MEDIUM":2}.get(x.get("severity",""),3))[:4]:
            parts.append(f"  [{f.get('severity')}] {f.get('title')}: {f.get('evidence','')[:200]} | TTP:{f.get('mitre_ttp','?')}")

    return _truncate("\n\n".join(parts), max_chars=7000)


# ── Individual analysis functions ─────────────────────────────────────────────

async def analyse_domain(domain: str, hint: str, telemetry: dict,
                          decision_bot_ctx: dict = {}) -> DomainFinding:
    data = _extract_domain_data(telemetry, domain)
    if not data:
        return DomainFinding(domain=domain, risk_level="CLEAN",
                             findings=[], summary="No data collected for this domain.")

    ctx_block = _build_context_block(decision_bot_ctx)
    system    = _DOMAIN_SYSTEM.format(context_block=ctx_block if ctx_block else "")
    prompt    = f"ANALYSIS TASK: {hint}\n\nTELEMETRY DATA:\n{data}"

    try:
        raw    = await _call_azure(system, prompt, max_tokens=1200)
        parsed = json.loads(raw)
        return DomainFinding(
            domain=domain,
            risk_level=parsed.get("risk_level", "UNKNOWN"),
            findings=parsed.get("findings", []),
            summary=parsed.get("summary", ""),
            raw=raw,
        )
    except Exception as exc:
        logger.error("Domain analysis [%s] failed: %s", domain, exc)
        return DomainFinding(domain=domain, risk_level="UNKNOWN", findings=[],
                             summary="Analysis failed", error=str(exc))


async def analyse_malware(domain_reports: list[DomainFinding],
                           telemetry: dict,
                           decision_bot_ctx: dict = {}) -> MalwareReport:
    evidence = _build_malware_input(domain_reports, telemetry, decision_bot_ctx)
    if not evidence:
        return MalwareReport(summary="No evidence available for malware analysis.")
    try:
        raw    = await _call_azure(_MALWARE_SYSTEM, evidence, max_tokens=1400)
        parsed = json.loads(raw)
        return MalwareReport(
            malware_detected=bool(parsed.get("malware_detected", False)),
            malware_families=parsed.get("malware_families", []),
            tools_identified=parsed.get("tools_identified", []),
            packed_or_obfuscated=bool(parsed.get("packed_or_obfuscated", False)),
            obfuscation_techniques=parsed.get("obfuscation_techniques", []),
            summary=parsed.get("summary", ""),
        )
    except Exception as exc:
        logger.error("Malware analysis failed: %s", exc)
        return MalwareReport(summary="Malware analysis failed", error=str(exc))


async def analyse_attack(domain_reports: list[DomainFinding],
                          malware_report: MalwareReport,
                          decision_bot_ctx: dict = {}) -> AttackReport:
    evidence = _build_attack_input(domain_reports, malware_report, decision_bot_ctx)
    if not evidence:
        return AttackReport(summary="No evidence available for attack classification.")
    try:
        raw    = await _call_azure(_ATTACK_SYSTEM, evidence, max_tokens=1400)
        parsed = json.loads(raw)
        return AttackReport(
            attack_type=parsed.get("attack_type", "Unknown"),
            threat_actor_profile=parsed.get("threat_actor_profile", {}),
            kill_chain_stages_completed=parsed.get("kill_chain_stages_completed", []),
            current_stage=parsed.get("current_stage", "Unknown"),
            dwell_time_estimate=parsed.get("dwell_time_estimate", "Unknown"),
            lateral_movement_detected=bool(parsed.get("lateral_movement_detected", False)),
            data_exfiltration_risk=parsed.get("data_exfiltration_risk", "UNKNOWN"),
            attack_vector=parsed.get("attack_vector", "Unknown"),
            full_mitre_ttps=parsed.get("full_mitre_ttps", []),
            campaign_indicators=parsed.get("campaign_indicators", []),
            summary=parsed.get("summary", ""),
        )
    except Exception as exc:
        logger.error("Attack analysis failed: %s", exc)
        return AttackReport(summary="Attack analysis failed", error=str(exc))


async def analyse_process_tree(telemetry: dict,
                                decision_bot_ctx: dict = {}) -> ProcessTreeReport:
    data = _extract_process_data(telemetry)
    if not data:
        return ProcessTreeReport(summary="No process data available.")

    ctx = _build_context_block(decision_bot_ctx)
    prompt = f"{ctx}\n\nPROCESS DATA:\n{data}" if ctx else f"PROCESS DATA:\n{data}"

    try:
        raw    = await _call_azure(_PROCESS_TREE_SYSTEM, prompt, max_tokens=1600)
        parsed = json.loads(raw)
        return ProcessTreeReport(
            process_tree=parsed.get("process_tree", []),
            suspicious_chains=parsed.get("suspicious_chains", []),
            injected_processes=parsed.get("injected_processes", []),
            hollow_processes=parsed.get("hollow_processes", []),
            summary=parsed.get("summary", ""),
        )
    except Exception as exc:
        logger.error("Process tree analysis failed: %s", exc)
        return ProcessTreeReport(summary="Process tree analysis failed", error=str(exc))


async def synthesise_report(host: str, os_type: str, scan_time: str,
                             domain_reports: list[DomainFinding],
                             malware_report: MalwareReport,
                             attack_report: AttackReport,
                             process_tree_report: ProcessTreeReport,
                             decision_bot_ctx: dict,
                             telemetry: dict) -> EndpointAnalysisReport:
    report = EndpointAnalysisReport(
        host=host, os_type=os_type, scan_time=scan_time,
        domain_reports=domain_reports,
        malware_report=malware_report,
        attack_report=attack_report,
        process_tree_report=process_tree_report,
        decision_bot_context=decision_bot_ctx,
        raw_telemetry=telemetry,
    )

    # Build synthesis input
    parts = [f"HOST:{host}  OS:{os_type}  SCANNED:{scan_time}"]

    ctx = _build_context_block(decision_bot_ctx)
    if ctx:
        parts.append(ctx)

    parts.append(f"\nATTACK TYPE: {attack_report.attack_type}")
    parts.append(f"CURRENT STAGE: {attack_report.current_stage}")
    parts.append(f"DWELL TIME: {attack_report.dwell_time_estimate}")
    parts.append(f"LATERAL MOVEMENT: {attack_report.lateral_movement_detected}")
    parts.append(f"EXFIL RISK: {attack_report.data_exfiltration_risk}")

    if malware_report.malware_families:
        names = [m["name"] for m in malware_report.malware_families]
        parts.append(f"MALWARE: {', '.join(names)}")
    if malware_report.tools_identified:
        parts.append(f"TOOLS: {', '.join(malware_report.tools_identified)}")

    if process_tree_report.suspicious_chains:
        parts.append("SUSPICIOUS PROCESS CHAINS:")
        for ch in process_tree_report.suspicious_chains[:4]:
            parts.append(f"  [{ch.get('severity')}] {ch.get('chain')}: {ch.get('explanation','')[:150]}")

    for dr in domain_reports:
        parts.append(f"\nDOMAIN {dr.domain.upper()} — {dr.risk_level}: {dr.summary}")
        for f in [x for x in dr.findings if x.get("severity") in ("CRITICAL","HIGH")][:3]:
            parts.append(f"  [{f['severity']}] {f['title']}: {f.get('evidence','')[:150]}")

    synthesis_input = _truncate("\n".join(parts), max_chars=8000)

    try:
        raw    = await _call_azure(_SYNTHESIS_SYSTEM, synthesis_input, max_tokens=1400)
        parsed = json.loads(raw)
        report.overall_risk          = parsed.get("overall_risk", "UNKNOWN")
        report.compromise_likelihood = int(parsed.get("compromise_likelihood", 0))
        report.active_threat         = bool(parsed.get("active_threat", False))
        report.threat_type           = parsed.get("threat_type", "Unknown")
        report.attack_stage          = parsed.get("attack_stage", "Unknown")
        report.executive_summary     = parsed.get("executive_summary", "")
        report.key_findings          = parsed.get("key_findings", [])
        report.mitre_ttps            = parsed.get("mitre_ttps", [])
        report.immediate_actions     = parsed.get("immediate_actions", [])
        report.iocs_found            = parsed.get("iocs_found", {})
        report.recommended_verdict   = parsed.get("recommended_verdict", "INVESTIGATE")
        report.remediation_steps     = parsed.get("remediation_steps", [])
    except Exception as exc:
        logger.error("Synthesis failed: %s", exc)
        risks  = {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"CLEAN":0,"UNKNOWN":0}
        mr     = max(domain_reports, key=lambda d: risks.get(d.risk_level, 0), default=None)
        report.overall_risk      = mr.risk_level if mr else "UNKNOWN"
        report.executive_summary = f"Synthesis failed: {exc}"
        report.key_findings      = [f"{d.domain}: {d.summary}" for d in domain_reports if d.risk_level not in ("CLEAN","UNKNOWN")]
        report.error             = str(exc)

    return report