## Analysis Bot - Quick Reference Card

### 🚀 Start Services

**Local Development:**
```bash
source venv/bin/activate
python main.py                                  # API
streamlit run frontend/pages/endpoint_analysis.py  # Dashboard
```

**Docker:**
```bash
docker-compose up -d
```

### 📍 Access Points

| Service | URL |
|---------|-----|
| Dashboard | http://localhost:8501 |
| API | http://localhost:8000 |
| API Docs | http://localhost:8000/docs |
| Health | http://localhost:8000/health |

### 🔌 Endpoint Configuration

**Linux SSH Password:**
```
Host: 192.168.1.100
OS: linux
Username: analyst
Password: secret
Auth: password
```

**Linux SSH Key:**
```
Host: 192.168.1.100
OS: linux
Username: analyst
Auth: key
Key Path: /path/to/id_rsa
```

**Windows WinRM:**
```
Host: 192.168.1.200
OS: windows
Username: Administrator
Password: secret
Port: 5985
```

### 💻 CLI Scans

```bash
# Local machine
python main.py cli --os local

# Remote Linux (password)
python main.py cli --host 192.168.1.100 --os linux \
  --username analyst --password secret

# Remote Linux (SSH key)
python main.py cli --host 192.168.1.100 --os linux \
  --username analyst --key-path ~/.ssh/id_rsa --auth key

# Remote Windows
python main.py cli --host 192.168.1.200 --os windows \
  --username Administrator --password secret
```

### 🔌 API Calls

**Start Scan:**
```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "endpoint": {
      "host": "192.168.1.100",
      "os_type": "linux",
      "username": "analyst",
      "password": "secret"
    }
  }'
```

**Check Status:**
```bash
curl http://localhost:8000/scan/{scan_id}/status
```

**Get Results:**
```bash
curl http://localhost:8000/scan/{scan_id}/result > report.json
```

**List All Scans:**
```bash
curl http://localhost:8000/scans
```

### 📝 Configuration

**Edit .env:**
```bash
nano .env  # Linux
# or
code .env  # VS Code
```

**Required Settings:**
```
AZURE_OPENAI_KEY=your-key
AZURE_OPENAI_ENDPOINT=https://your-resource.openai.azure.com/
ENDPOINT_HOST=192.168.1.100
ENDPOINT_OS_TYPE=linux
```

### 📊 Monitoring Logs

**Main Log:**
```bash
tail -f ./logs/analysis_bot.log
```

**Error Log:**
```bash
tail -f ./logs/analysis_bot_errors.log
```

**Scan-Specific:**
```bash
tail -f ./logs/scan_{scan_id}.log
```

**Docker Logs:**
```bash
docker-compose logs -f analysis-bot-api
docker-compose logs -f streamlit-dashboard
```

### 🧹 Cleanup

**Stop Services:**
```bash
# Local
Ctrl+C in each terminal

# Docker
docker-compose down
```

**Clean Logs:**
```bash
rm -rf ./logs/*
```

**Clean Scan Results (in memory):**
```bash
# Restart API server
```

### 🔍 Troubleshooting

**Check Health:**
```bash
curl http://localhost:8000/health
```

**Test SSH Connection:**
```bash
ssh analyst@192.168.1.100
```

**Test WinRM Connection:**
```bash
Test-WSMan -ComputerName 192.168.1.200
```

**Verify Python:**
```bash
python --version
pip list | grep paramiko
```

**Check Azure OpenAI:**
```bash
curl -H "api-key: $AZURE_OPENAI_KEY" \
  "$AZURE_OPENAI_ENDPOINT/openai/deployments?api-version=2024-02-01"
```

### 📦 Key Files

| File | Purpose |
|------|---------|
| `main.py` | API + CLI entry point |
| `backend/endpoint_agent/connector.py` | Endpoint connections |
| `backend/endpoint_agent/analysis_bot.py` | LLM analysis |
| `backend/endpoint_agent/scanner.py` | Orchestration |
| `frontend/pages/endpoint_analysis.py` | Dashboard |
| `.env` | Configuration (create from .env.example) |
| `requirements.txt` | Dependencies |
| `docker-compose.yml` | Container setup |

### ⚡ Performance Tips

- **Timeout:** Increase if endpoint is slow: `ENDPOINT_TIMEOUT=60`
- **Concurrent:** Adjust Azure quotas for concurrent scans
- **Logging:** Change to text format for faster logging: `LOG_FORMAT=text`
- **Memory:** Results stored in memory; restart for cleanup

### 🔐 Security Tips

- **SSH Keys:** Store securely, not in .env
- **Passwords:** Use Azure Key Vault in production
- **API:** Put behind authentication/load balancer
- **Logs:** Exclude sensitive data (implemented by default)
- **Network:** Use VPN/private network for endpoint access

### 📞 Common Issues

| Issue | Solution |
|-------|----------|
| Connection refused | Check firewall, SSH on port 22, WinRM on 5985 |
| API key error | Verify AZURE_OPENAI_KEY and ENDPOINT set |
| Timeout | Increase ENDPOINT_TIMEOUT, check endpoint load |
| No results | Check .env configuration, verify endpoint access |
| Logs not found | Run `mkdir -p logs` first |

### 🎓 Learning Resources

- **README.md** - Full documentation
- **INTEGRATION.md** - Decision Bot workflow
- **Source code** - Well-commented Python
- **API Docs** - http://localhost:8000/docs (auto-generated)

---

**Last Updated:** April 23, 2024
**Version:** 1.0.0
