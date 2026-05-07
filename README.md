# 🛡️ Analysis Bot — Endpoint Forensics & AI-Powered Threat Detection

**Part 2 of the Agentic AI for Endpoint Security System**

This is the **Analysis Bot** — a production-ready endpoint forensics and malware detection engine that performs deep analysis on compromised or suspicious systems. It's designed to work standalone or as part of a 3-bot architecture alongside the **Decision Bot** and **Action Bot**.

## 🏗 Architecture Overview

```
The Analysis Bot processes endpoint data through:

1. COLLECTION (30+ forensic data sources)
   ├─ Linux: SSH commands (processes, network, logs, autostart, users, files, config, software)
   └─ Windows: PowerShell/WinRM queries (similar 25+ data sources)

2. DOMAIN ANALYSIS (8 concurrent LLM calls)
   ├─ Processes (unsigned binaries, temp execs, suspicious chains)
   ├─ Network (C2 connections, unusual ports, DNS tunneling)
   ├─ Autostart (registry keys, scheduled tasks, WMI subscriptions)
   ├─ Users (privilege abuse, login anomalies, brute force)
   ├─ Files (temp executables, double extensions, packed scripts)
   ├─ Logs (auth failures, cleared logs, encoded PowerShell)
   ├─ Config (disabled AV/EDR, AMSI bypass, firewall rules)
   └─ Software (hack tools, RATs, miners, unsigned drivers)

3. SPECIALIZED ANALYSIS (5 sequential/concurrent steps)
   ├─ Malware Identification (family, variant, capabilities, IOCs)
   ├─ Process Tree Analysis (suspicious chains, injected/hollow procs)
  ├─ Volatility Memory Forensics (memory image plugins for process/network/malfind evidence)
  ├─ Ghidra-Assisted Reverse Engineering (candidate binaries + optional headless integration)
   └─ Attack Classification (attack type, threat actor, kill chain, dwell time)

4. SYNTHESIS
   └─ Final LLM call combines all findings into comprehensive report

5. OUTPUT
   └─ Streamlit dashboard + REST API + JSON reports
```

### Optional Ghidra Integration

If you have Ghidra installed locally, set `GHIDRA_ENABLE=true` plus `GHIDRA_HOME` or `GHIDRA_HEADLESS` in `.env` to run real `analyzeHeadless` execution on local suspicious binaries collected during a scan.
You can optionally force a target sample using `GHIDRA_SAMPLE_PATH` and tune runtime with `GHIDRA_TIMEOUT` and `GHIDRA_MAX_FILES`.

### Optional Volatility Integration

To add memory forensics, set `VOLATILITY_ENABLE=true`, configure `VOLATILITY_PATH`, and provide a local dump path via `VOLATILITY_MEMORY_DUMP`.
Example:

`VOLATILITY_PATH=python3 /opt/volatility3/vol.py`

## 🚀 Quick Start

### Prerequisites

- **Python 3.11+**
- **Azure OpenAI account** with GPT-4o-mini deployment
- **Git** (for SSH key access)
- **Docker + Docker Compose** (optional, for containerized deployment)

### Option 1: Local Installation (Development/Testing)

```bash
# Clone/navigate to project
cd /home/LabsKraft/Desktop/analysis-bot/soc-bot

# Create virtual environment
python3.11 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Setup configuration
cp .env.example .env
# Edit .env with your Azure OpenAI credentials and endpoint connection details
nano .env

# Test local endpoint analysis
python main.py cli --host localhost --os local

# Start API server (in one terminal)
python main.py

# Start Streamlit dashboard (in another terminal)
streamlit run frontend/pages/endpoint_analysis.py
```

Then open:
- **API**: http://localhost:8000
- **Dashboard**: http://localhost:8501

### Option 2: Docker Compose (Production)

```bash
# Setup environment
cp .env.example .env
# Edit .env with your credentials
nano .env

# Build and run
docker-compose up -d

# View logs
docker-compose logs -f analysis-bot-api
docker-compose logs -f streamlit-dashboard

# Stop
docker-compose down
```

Then open:
- **Dashboard**: http://localhost:8501
- **API**: http://localhost:8000

## 🔌 Connecting to Endpoints

### Linux (SSH Password)

```env
ENDPOINT_OS_TYPE=linux
ENDPOINT_HOST=192.168.1.100
ENDPOINT_PORT=22
ENDPOINT_USERNAME=analyst
ENDPOINT_PASSWORD=secret123
ENDPOINT_AUTH=password
```

### Linux (SSH Key)

```env
ENDPOINT_OS_TYPE=linux
ENDPOINT_HOST=192.168.1.100
ENDPOINT_PORT=22
ENDPOINT_USERNAME=analyst
ENDPOINT_AUTH=key
ENDPOINT_KEY_PATH=/home/user/.ssh/id_rsa
ENDPOINT_KEY_PASSPHRASE=optional
```

### Windows (WinRM)

```env
ENDPOINT_OS_TYPE=windows
ENDPOINT_HOST=192.168.1.200
ENDPOINT_PORT=5985
ENDPOINT_USERNAME=Administrator
ENDPOINT_PASSWORD=secretpass
ENDPOINT_AUTH=ntlm
ENDPOINT_USE_SSL=false
```

### Local Machine (Testing)

```env
ENDPOINT_OS_TYPE=local
```

## 📡 Integration with Decision Bot

When your **Decision Bot** has triage'd an alert, pass its context to correlate analysis:

```bash
# Via API
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "endpoint": {
      "host": "192.168.1.100",
      "os_type": "linux",
      "auth": "password",
      "username": "root",
      "password": "secret"
    },
    "decision_bot_context": {
      "verdict": "MALICIOUS",
      "confidence_pct": 87,
      "attack_narrative": "Suspected ransomware via phishing",
      "mitre_ttps": ["T1059.001", "T1053.005"],
      "src_ip": "10.0.0.50",
      "domain": "malicious-c2.com",
      "file_hash": "d131dd02c5e6eec4693d23c3d0b46b02",
      "command_line": "cmd.exe /c powershell -enc...",
      "kill_chain_stage": "Installation"
    }
  }'
```

## 🎯 API Endpoints

### Submit Scan
```bash
POST /scan
{
  "endpoint": {...},
  "decision_bot_context": {...}  # optional
}
```
Returns: `{"scan_id": "scan_20240101_120000_abcd1234", "status": "queued"}`

### Check Scan Status
```bash
GET /scan/{scan_id}/status
```
Returns: `{"scan_id": "...", "status": "running|completed|failed", "progress_pct": 42, "current_step": "..."}`

### Get Full Result
```bash
GET /scan/{scan_id}/result
```
Returns: Complete analysis report (JSON)

### Get Executive Report
```bash
GET /scan/{scan_id}/report
```
Returns: Summary (executive summary, findings, actions, verdict)

### List All Scans
```bash
GET /scans
```
Returns: List of all scans with their status

### Health Check
```bash
GET /health
```
Returns: `{"status": "ok", "service": "analysis-bot"}`

## 💻 CLI Usage

### Scan a Local Machine
```bash
python main.py cli --host localhost --os local
```

### Scan a Remote Linux Endpoint
```bash
python main.py cli \
  --host 192.168.1.100 \
  --os linux \
  --username analyst \
  --password secret123 \
  --auth password
```

### Scan a Remote Windows Endpoint
```bash
python main.py cli \
  --host 192.168.1.200 \
  --os windows \
  --username Administrator \
  --password secretpass
```

### SSH Key Authentication
```bash
python main.py cli \
  --host 192.168.1.100 \
  --os linux \
  --username analyst \
  --key-path /home/user/.ssh/id_rsa \
  --auth key
```

## 📊 Output Report Structure

The Analysis Bot generates a comprehensive report with:

### Overall Assessment
- **Overall Risk**: CRITICAL | HIGH | MEDIUM | LOW | CLEAN
- **Compromise Likelihood**: 0-100%
- **Active Threat**: True/False
- **Threat Type**: Ransomware | APT | Cryptominer | etc.
- **Recommended Verdict**: ISOLATE | INVESTIGATE | MONITOR | CLEAN

### Domain Findings (8 categories)
Each domain provides:
- **Risk Level**: CRITICAL | HIGH | MEDIUM | LOW | CLEAN
- **Findings**: Array of {severity, title, detail, evidence, mitre_ttp, recommendation}
- **Summary**: 2-3 sentence analysis

### Malware Report
- **Malware Detected**: True/False
- **Malware Families**: [{name, confidence, variant, type, capabilities, iocs, evidence}]
- **Tools Identified**: List of hack tools/RATs
- **Obfuscation Techniques**: Packing, encoding, etc.

### Attack Classification
- **Attack Type**: Targeted attack category
- **Threat Actor Profile**: {sophistication, motivation, likely_group, ttps_match}
- **Kill Chain Stages**: Full MITRE ATT&CK mapping
- **Dwell Time Estimate**: How long attacker has been present
- **Lateral Movement Detected**: True/False
- **Data Exfiltration Risk**: HIGH | MEDIUM | LOW | NONE

### Process Tree Analysis
- **Suspicious Chains**: Parent→child chain analysis
- **Injected Processes**: Detected process injection
- **Hollow Processes**: Detected process hollowing

### IOCs & Recommendations
- **IOCs Found**: {ips, domains, hashes, files, registry_keys, mutexes}
- **Immediate Actions**: Concrete steps (e.g., "Kill PID 4821")
- **Remediation Steps**: Detailed recovery plan

## 🔐 Configuration

All configuration via `.env` file (copy from `.env.example`):

### Azure OpenAI
```env
AZURE_OPENAI_KEY=your-key
AZURE_OPENAI_ENDPOINT=https://your-resource.openai.azure.com/
AZURE_OPENAI_DEPLOYMENT=gpt-4o-mini
AZURE_OPENAI_API_VERSION=2024-02-01
```

### Endpoint Connection
```env
ENDPOINT_HOST=192.168.1.100
ENDPOINT_OS_TYPE=linux|windows|local
ENDPOINT_PORT=22|5985
ENDPOINT_USERNAME=analyst
ENDPOINT_PASSWORD=secret
ENDPOINT_AUTH=password|key|ntlm
ENDPOINT_TIMEOUT=20
```

### API Server
```env
API_HOST=0.0.0.0
API_PORT=8000
API_DEBUG=false
```

### Logging
```env
LOG_LEVEL=DEBUG|INFO|WARNING|ERROR|CRITICAL
LOG_FORMAT=json|text
LOG_DIR=./logs
```

## 📝 Logging

The Analysis Bot produces structured logs:

- **Main log**: `./logs/analysis_bot.log`
- **Error log**: `./logs/analysis_bot_errors.log`
- **Scan-specific log**: `./logs/scan_{scan_id}.log`

Supports JSON logging for log aggregation (Splunk, ELK, Datadog, etc.).

## 🧪 Testing

### Test Connection Without Scan
```bash
curl http://localhost:8000/health
```

### Mock Local Scan
```bash
python main.py cli --host localhost --os local
```

### Integration Test
```bash
pytest backend/tests/ -v
```

## 🛠 Development

### Code Structure
```
soc-bot/
├── backend/
│   ├── endpoint_agent/
│   │   ├── analysis_bot.py      # LLM analysis logic
│   │   ├── scanner.py            # Orchestration
│   │   ├── connector.py           # Endpoint connections
│   │   └── collectors/
│   │       ├── linux_collector.py
│   │       └── windows_collector.py
│   ├── logging_config.py          # Logging setup
│   └── __init__.py
├── frontend/
│   └── pages/
│       └── endpoint_analysis.py   # Streamlit dashboard
├── main.py                         # API + CLI entry point
├── requirements.txt
├── docker-compose.yml
├── Dockerfile
├── .env.example
└── README.md
```

### Adding New Collection Methods

Edit `backend/collectors/linux_collector.py` or `backend/collectors/windows_collector.py`:

```python
def new_collection_method(self) -> dict:
    """Description of what this collects."""
    return {
        "data_key": _run(self.conn, "shell command"),
    }
```

Then add to `collect_all()` dict.

### Customizing GPT Prompts

Edit the `_DOMAIN_SYSTEM`, `_MALWARE_SYSTEM`, `_ATTACK_SYSTEM`, etc. strings in `backend/endpoint_agent/analysis_bot.py`.

## 🚨 Troubleshooting

### "Connection Refused" Error
- Verify endpoint is reachable: `ping {host}`
- Check credentials (username, password, SSH key)
- Verify firewall allows SSH (22) or WinRM (5985)
- For SSH key: `ssh -i /path/to/key user@host`

### "Azure OpenAI API key not configured"
- Copy `.env.example` to `.env`
- Add your Azure credential in `.env`
- Ensure `AZURE_OPENAI_KEY` and `AZURE_OPENAI_ENDPOINT` are set

### "Timeout waiting for response"
- Increase `ENDPOINT_TIMEOUT` in `.env`
- Check endpoint performance (high CPU/memory)
- Try with smaller timeout on local test first

### "ModuleNotFoundError: paramiko"
- Run `pip install paramiko` or `pip install -r requirements.txt`

### "Scan stuck at 'collecting telemetry'"
- Check SSH/WinRM connection manually
- Verify credentials and firewall
- Check endpoint resource usage
- Increase timeout: `ENDPOINT_TIMEOUT=60`

## 🔄 Production Deployment

### Using Docker Compose
```bash
docker-compose up -d --scale analysis-bot-api=2
```

### Using Kubernetes
```bash
kubectl apply -f k8s-manifest.yaml
```

### Behind a Load Balancer
- API is stateless (scan results stored in memory/database)
- Configure sticky sessions for Streamlit dashboard
- Use persistent volume for logs

### Monitoring
- API health: `GET /health`
- Logs: `./logs/analysis_bot.log`
- Metrics: Export logs to Prometheus/Grafana

## 📞 Support

For issues or questions:
1. Check logs: `tail -f ./logs/analysis_bot.log`
2. Verify `.env` configuration
3. Test endpoint connectivity manually
4. Restart services: `docker-compose restart`

## 📄 License

This project is part of the "Agentic AI for Endpoint Security" system.

---

**Next Steps:**
- Deploy with Decision Bot and Action Bot
- Integrate with your SOC/SIEM
- Configure for your environment
- Test with known malware samples
- Monitor production logs
