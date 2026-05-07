# 🛡️ Analysis Bot - User Guide

## Quick Start

### 1. Add an Endpoint Device

**Via UI (Recommended):**
- Open the dashboard: `http://localhost:8501`
- Go to **"🔌 Connect & Scan"** tab
- Select **OS Type**: Choose `linux`, `windows`, or `local`

**For Linux/Windows:**
- Enter the **Host/IP** address
- Set the **Port** (default: 22 for SSH, 5985 for WinRM)
- Choose **Authentication Method**:
  - **Password**: Enter username + password
  - **SSH Key**: Provide key path + optional passphrase

**For Local Analysis:**
- No additional setup needed - analyzes the current machine

### 2. Test Connection

Click **"🔗 Test Connection"** to verify connectivity before running a full scan.

You should see confirmation like:
```
✓ Connected! Connected successfully
```

### 3. Quick Analysis Tests

After testing the connection, you can run quick tests for specific checks:

| Button | Tests For | Time |
|--------|-----------|------|
| 🦠 **Test Malware** | Malware families, signatures | 2-3 min |
| 🔍 **Test System Activity** | Running processes, services | 2-3 min |
| ⚔️ **Test Attack Signs** | Attack indicators, tactics | 2-3 min |
| 🌳 **Test Process Tree** | Process hierarchy, suspicious chains | 2-3 min |

### 4. Full Deep Scan

Click **"🚀 Start Deep Scan"** to run complete forensic analysis:

```
Runs: 
✓ Collection from 30 data sources (Linux) / 25 (Windows)
✓ 8 concurrent LLM domain analyses
✓ Malware identification
✓ Attack classification
✓ Process tree analysis
✓ Volatility memory forensics (optional)
✓ Ghidra-assisted reverse engineering guidance
✓ Synthesis & final verdict
```

**Estimated time**: 3-6 minutes depending on endpoint size

### 5. View Results

Results appear in the **"📋 Analysis Report"** tab with:
- **Malware Report**: Detected families, capabilities, IOCs
- **Attack Report**: Attack type, threat actor profile, MITRE ATT&CK links
- **Process Tree**: Suspicious chains, injected processes, process hierarchy
- **Volatility**: Memory image plugin results (pslist/pstree/netscan/malfind equivalents)
- **Ghidra**: Candidate binaries/scripts for reverse engineering plus optional headless integration guidance
- **Domain Findings**: Per-domain analysis (processes, network, autostart, etc.)
- **IOCs**: All indicators of compromise extracted

### Optional Volatility Setup

To enable Volatility memory forensics, add the following to `.env`:

```bash
VOLATILITY_ENABLE=true
VOLATILITY_PATH=python3 /opt/volatility3/vol.py
VOLATILITY_MEMORY_DUMP=/evidence/host.mem
VOLATILITY_TIMEOUT=90
```

### Optional Ghidra Setup

To enable Ghidra-assisted reverse engineering, add the following to `.env`:

```bash
GHIDRA_ENABLE=true
GHIDRA_HOME=/opt/ghidra_11.2_PUBLIC
# or set GHIDRA_HEADLESS=/opt/ghidra_11.2_PUBLIC/support/analyzeHeadless
GHIDRA_SAMPLE_PATH=/evidence/suspicious.bin   # optional forced local sample
GHIDRA_TIMEOUT=120
GHIDRA_MAX_FILES=2
```

When enabled, the bot now executes `analyzeHeadless` on local candidate files and stores command output in the Ghidra report.

---

## Examples

### Example 1: Analyze Local Machine
1. Go to "🔌 Connect & Scan"
2. Select OS: **local**
3. Click "🔗 Test Connection" ✓
4. Click **"🚀 Start Deep Scan"**
5. Wait 3-6 minutes
6. View results in "📋 Analysis Report"

### Example 2: Analyze Remote Linux Server
1. Enter **Host/IP**: `192.168.1.100`
2. Select **OS**: `linux`
3. Select **Port**: `22`
4. **Auth**: Password
   - Username: `analyst`
   - Password: `*****`
5. Click "🔗 Test Connection" ✓
6. (Optional) Try quick tests first
7. Click **"🚀 Start Deep Scan"**
8. Check results

### Example 3: Analyze Windows Server
1. Enter **Host/IP**: `192.168.1.50`
2. Select **OS**: `windows`
3. Select **Port**: `5985` (WinRM)
4. **Auth**: Password
   - Username: `Administrator`
   - Password: `*****`
5. Click "🔗 Test Connection" ✓
6. Click **"🚀 Start Deep Scan"**

---

## Integration with Decision Bot

**If using Decision Bot context:**

1. Go to **"📡 Decision Bot Context"** tab
2. Paste Decision Bot verdict JSON:
```json
{
  "verdict": "ISOLATE",
  "confidence_pct": 85,
  "attack_narrative": "Suspicious PowerShell process detected",
  "mitre_ttps": ["T1059.001", "T1546"],
  "src_ip": "10.0.0.5",
  "kill_chain_stage": "Exploitation"
}
```
3. Go to **"🔌 Connect & Scan"** tab
4. Run scan - analysis will be correlated with Decision Bot findings

---

## API Usage (Programmatic)

### Test Connection
```bash
curl "http://localhost:8000/endpoint/test-connection?host=192.168.1.100&os_type=linux&username=analyst&password=pass&port=22"
```

### Submit Scan
```bash
curl -X POST "http://localhost:8000/endpoint/scan" \
  -H "Content-Type: application/json" \
  -d '{
    "endpoint": {
      "host": "192.168.1.100",
      "os_type": "linux",
      "port": 22,
      "username": "analyst",
      "password": "pass",
      "auth": "password"
    },
    "decision_bot_context": {
      "verdict": "ISOLATE",
      "confidence_pct": 85
    }
  }'
```

Returns JSON report with all findings.

---

## Troubleshooting

### Issue: "Connection failed"
- ✓ Verify host is reachable (`ping` it)
- ✓ Verify SSH/WinRM port is open
- ✓ Verify username/password are correct
- ✓ Check firewall rules

### Issue: "Scan taking too long"
- Normal for first scans (3-6 min)
- Check `/tmp/api.log` for progress

### Issue: "No malware detected" but suspicious activity found
- Check other reports (Attack, Process Tree, Network)
- Malware analysis needs LLM configured for full detection
- See raw telemetry in report

### Issue: Local scan not working
- Ensure `local` OS type is selected
- Verify `sudo` access if analyzing protected files
- Check logs: `tail -50 /tmp/api.log`

---

## API Endpoints Reference

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/endpoint/test-connection` | GET | Test endpoint connectivity |
| `/endpoint/scan` | POST | **Synchronous** full scan (returns complete report) |
| `/scan` | POST | **Asynchronous** scan (returns scan_id for polling) |
| `/scan/{scan_id}/status` | GET | Get async scan progress |
| `/scan/{scan_id}/result` | GET | Get async scan full result |
| `/health` | GET | Health check |

---

## Configuration Variables

Set in `.env`:
```bash
# Azure OpenAI (for LLM analysis)
AZURE_OPENAI_KEY=xxx
AZURE_OPENAI_ENDPOINT=https://xxx.cognitiveservices.azure.com/

# API Server
API_HOST=0.0.0.0
API_PORT=8000

# Streamlit Dashboard
STREAMLIT_SERVER_PORT=8501
```

---

## Need Help?

- Check logs: `tail -100 /tmp/api.log`
- Test connection first before full scan
- Try quick analysis tests to isolate issues
- See INTEGRATION.md for Decision Bot examples
