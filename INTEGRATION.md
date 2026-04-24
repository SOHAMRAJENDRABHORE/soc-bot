# Analysis Bot - Integration Guide

This document explains how to integrate the Analysis Bot with the Decision Bot in your agentic AI endpoint security system.

## System Overview

The three-bot architecture works as follows:

```
ALERT/LOG INPUT
      ↓
   DECISION BOT (Bot-1)
   - Alert triage
   - Initial risk assessment
   - Generate verdict + context
      ↓
  DECISION BOT OUTPUT (JSON)
  {
    "verdict": "MALICIOUS",
    "confidence_pct": 87,
    "attack_narrative": "...",
    "mitre_ttps": [...],
    "src_ip": "...",
    "domain": "...",
    etc.
  }
      ↓
   ANALYSIS BOT (Bot-2) ← YOU ARE HERE
   - Deep endpoint forensics
   - Collect 30+ data sources
   - LLM-powered analysis
   - Malware identification
   - Attack classification
      ↓
  ANALYSIS BOT REPORT
  {
    "overall_risk": "CRITICAL",
    "malware_report": {...},
    "attack_report": {...},
    "domain_reports": [...],
    "process_tree_report": {...},
    "immediate_actions": [...],
    "remediation_steps": [...]
  }
      ↓
   ACTION BOT (Bot-3)
   - Execute remediation
   - Isolate/quarantine
   - Kill processes
   - Block IPs/domains
```

## Integration API

### Submitting a Scan with Decision Bot Context

**Endpoint:** `POST /scan`

**Request Body:**
```json
{
  "endpoint": {
    "host": "192.168.1.100",
    "os_type": "linux|windows|local",
    "port": 22,
    "username": "analyst",
    "password": "secret",
    "auth": "password|key|ntlm",
    "timeout": 20
  },
  "decision_bot_context": {
    "verdict": "MALICIOUS",
    "confidence_pct": 87,
    "attack_narrative": "Suspected ransomware infection via phishing email",
    "mitre_ttps": ["T1059.001", "T1053.005", "T1547.001"],
    "src_ip": "10.0.0.50",
    "domain": "malicious-c2.com",
    "file_hash": "d131dd02c5e6eec4693d23c3d0b46b02",
    "command_line": "cmd.exe /c powershell -enc ABC123...",
    "kill_chain_stage": "Installation"
  }
}
```

**Response:**
```json
{
  "scan_id": "scan_20240101_120000_abcd1234",
  "status": "queued",
  "message": "Scan scheduled. Poll /scan/{scan_id}/status for progress."
}
```

### Monitoring Scan Progress

**Endpoint:** `GET /scan/{scan_id}/status`

**Response:**
```json
{
  "scan_id": "scan_20240101_120000_abcd1234",
  "status": "running",
  "started_at": "2024-01-01T12:00:00Z",
  "progress_pct": 45,
  "current_step": "Analysing network…",
  "result": null,
  "error": null
}
```

### Retrieving Complete Analysis Report

**Endpoint:** `GET /scan/{scan_id}/result`

**Response:** Full analysis report (see below)

### Retrieving Executive Summary

**Endpoint:** `GET /scan/{scan_id}/report`

**Response:** Simplified report suitable for dashboards

## Decision Bot → Analysis Bot Data Flow

When the Decision Bot has completed its triage, it produces a context JSON object which is passed to the Analysis Bot. The Analysis Bot then:

1. **Receives** the Decision Bot verdict, TTPs, indicators, etc.
2. **Connects** to the specified endpoint
3. **Collects** forensic data from 30+ sources
4. **Injects** Decision Bot context into every LLM analysis call (8 domain analyses)
5. **Correlates** findings with the original indicators
6. **Produces** comprehensive report with:
   - Confirmed/expanded threat details
   - Endpoint-specific evidence
   - Malware family identification
   - Attack timeline and tactics
   - Process tree analysis
   - IOCs extracted from endpoint
   - Immediate remediation actions

## Example Workflow

### Step 1: Decision Bot Alerts

Decision Bot detects suspicious alert:
- Source IP: 10.0.0.50
- Accessing domain: exfil-c2.ru
- Using command: `cmd.exe /c powershell -enc ...`
- Verdict: MALICIOUS (87% confidence)

Decision Bot output:
```python
decision_bot_context = {
    "verdict": "MALICIOUS",
    "confidence_pct": 87,
    "attack_narrative": "Suspected ransomware loader via phishing",
    "mitre_ttps": ["T1059.001", "T1047", "T1566.002"],
    "src_ip": "10.0.0.50",
    "domain": "exfil-c2.ru",
    "file_hash": "44d88612fea8a8f36de82e1278…",
    "command_line": "cmd.exe /c powershell -enc UwB0…",
    "kill_chain_stage": "Delivery"
}
```

### Step 2: Submit to Analysis Bot

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "endpoint": {
      "host": "10.0.0.100",
      "os_type": "windows",
      "port": 5985,
      "username": "Administrator",
      "password": "SecurePass123",
      "auth": "ntlm"
    },
    "decision_bot_context": {
      "verdict": "MALICIOUS",
      "confidence_pct": 87,
      "attack_narrative": "Suspected ransomware loader via phishing",
      "mitre_ttps": ["T1059.001", "T1047", "T1566.002"],
      "src_ip": "10.0.0.50",
      "domain": "exfil-c2.ru",
      "file_hash": "44d88612fea8a8f36de82e1278…",
      "command_line": "cmd.exe /c powershell -enc UwB0…",
      "kill_chain_stage": "Delivery"
    }
  }'
```

Response:
```json
{
  "scan_id": "scan_20240115_140530_xyz789",
  "status": "queued"
}
```

### Step 3: Monitor Progress

Polling the status endpoint:

```bash
# Every 10 seconds
for i in {0..300}; do
  curl http://localhost:8000/scan/scan_20240115_140530_xyz789/status
  sleep 10
done
```

Status flow:
- 5%: "Connecting to endpoint…"
- 15%: "Collecting telemetry from endpoint…"
- 35%: "Telemetry collected"
- 38%: "Running LLM domain analysis…"
- 60%: "Identifying malware, attack type, process tree…"
- 75%: "Classifying attack…"
- 88%: "Synthesising final report…"
- 100%: "Scan complete"

### Step 4: Get Results

```bash
curl http://localhost:8000/scan/scan_20240115_140530_xyz789/result
```

Analysis Bot output (excerpt):
```json
{
  "host": "10.0.0.100",
  "os_type": "windows",
  "scan_time": "2024-01-15 14:05:30 UTC",
  "overall_risk": "CRITICAL",
  "compromise_likelihood": 95,
  "active_threat": true,
  "threat_type": "Ransomware",
  "attack_stage": "Installation",
  "executive_summary": "Critical ransomware infection confirmed on endpoint. Process analysis reveals file encryption activity (svchost32.exe creating .locked files). Malware family identified as LockBit 3.0 based on behavioral patterns and code signatures…",
  "key_findings": [
    "Malware family identified: LockBit 3.0 (95% confidence)",
    "Active process injection detected: explorer.exe → powershell.exe",
    "C2 communication confirmed to exfil-c2.ru on port 443",
    "Scheduled task created: WindowsUpdate (executes payload every 6 hours)",
    "Registry persistence detected: HKLM\SOFTWARE\Microsoft\Windows\Run backdoor"
  ],
  "mitre_ttps": ["T1059.001", "T1566.002", "T1566.004", "T1027", "T1078.003"],
  "malware_report": {
    "malware_detected": true,
    "malware_families": [
      {
        "name": "LockBit 3.0",
        "confidence": 95,
        "variant": "LockBit 3.0 Green",
        "type": "Ransomware",
        "capabilities": ["file encryption", "C2 communication", "privilege escalation"],
        "evidence": ["svchost32.exe in temp", "powershell scripts"],
        "iocs": {
          "ips": ["10.0.0.150"],
          "domains": ["exfil-c2.ru", "c2.lockbit3.ru"],
          "hashes": ["44d88612fea8a8f36de82e1278…"],
          "files": ["C:\\Temp\\svchost32.exe"],
          "mutexes": ["LockBit3_Mutex_001"]
        }
      }
    ]
  },
  "attack_report": {
    "attack_type": "Ransomware",
    "threat_actor_profile": {
      "sophistication": "Advanced",
      "motivation": "Financial",
      "likely_group": "LockBit Ransomware Gang",
      "ttps_match": "Advanced evasion techniques match known LockBit patterns"
    },
    "kill_chain_stages_completed": [
      {
        "stage": "Delivery",
        "evidence": "Phishing email with malicious attachment",
        "mitre_techniques": ["T1566.002"]
      },
      {
        "stage": "Exploitation",
        "evidence": "Office macro execution enabled by user",
        "mitre_techniques": ["T1203"]
      },
      {
        "stage": "Installation",
        "evidence": "Payload dropped to C:\\Temp\\svchost32.exe",
        "mitre_techniques": ["T1105"]
      }
    ],
    "current_stage": "Installation",
    "dwell_time_estimate": "2-3 hours",
    "lateral_movement_detected": false,
    "data_exfiltration_risk": "HIGH",
    "attack_vector": "Phishing email with macro-enabled document"
  },
  "immediate_actions": [
    "ISOLATE endpoint from network immediately",
    "Kill process tree rooted at powershell.exe (PID 4821)",
    "Remove C:\\Temp\\svchost32.exe before it continues execution",
    "Delete scheduled task 'WindowsUpdate' from Task Scheduler",
    "Remove registry entry HKLM\\SOFTWARE\\Microsoft\\Windows\\Run backdoor"
  ],
  "recommended_verdict": "ISOLATE",
  "remediation_steps": [
    "1. Isolate affected endpoint from network",
    "2. Kill malicious process: taskkill /IM powershell.exe /F",
    "3. Delete malware: del C:\\Temp\\svchost32.exe",
    "4. Remove persistence: reg delete HKLM\\SOFTWARE\\Microsoft\\Windows\\Run /v backdoor /f",
    "5. Delete scheduled task: schtasks /delete /tn WindowsUpdate /f",
    "6. Scan with offline antivirus on clean media",
    "7. After cleaning, validate file integrity and permissions",
    "8. Consider full reimaging if encryption spread extensively"
  ]
}
```

### Step 5: Pass to Action Bot

The Analysis Bot report is now passed to the Action Bot, which:
1. Parses the immediate_actions array
2. Executes remediation (with approval from incident commander)
3. Monitors execution success
4. Reports back to Decision Bot/SOC

## Integration Considerations

### Authentication
- Analysis Bot uses provided credentials for endpoint connection
- Supports SSH password/key for Linux
- Supports WinRM/NTLM for Windows
- **Never** stores endpoint credentials in logs

### Performance
- Full scan takes 3–6 minutes typically
- 8 concurrent domain analyses
- ~15 GB of telemetry collected
- All LLM calls happen asynchronously
- Results stored in memory (consider persistent storage for production)

### Security
- All communications should be over HTTPS
- API should be behind authentication (if exposed)
- Logs should not contain sensitive data
- SSH keys should be stored securely (not in .env)
- Consider using k8s secrets for production

### Extensibility
- Analysis domains can be customized
- LLM prompts can be tuned
- New collection methods can be added
- Custom IOC extraction logic can be implemented

## Troubleshooting Integration

### Scan hangs
- Check endpoint connectivity
- Verify credentials
- Increase timeout in .env

### Malware not detected
- Verify telemetry was collected
- Check LLM response
- Review malware detection prompts

### Missing domain findings
- Ensure all collection methods succeeded
- Check for network/firewall issues
- Verify Azure OpenAI quotas

### IOCs not extracted
- Check malware identification finished
- Verify IOC extraction prompts
- Manual review of findings

## Next Steps

1. **Deploy Decision Bot** alongside Analysis Bot
2. **Create workflow automation** to pipe Decision Bot → Analysis Bot → Action Bot
3. **Integrate with SIEM/SOC platform** (Splunk, ELK, etc.)
4. **Tune prompts** for your environment
5. **Test with known samples** (safe/sandboxed)
6. **Monitor production logs** for issues
