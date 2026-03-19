# AI SOC Triage Assistant — Complete Setup Guide

## Prerequisites

- Kali Linux (tested), Ubuntu 22.04+
- 32GB RAM (minimum for llama3)
- Docker installed (for Project 1 stack)
- Python 3.10+
- Projects 1–9 already deployed (recommended)

---

## Step 1: Install Ollama on Kali Linux
```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Start the Ollama service:
```bash
ollama serve &
```

Verify:
```bash
ollama --version
curl http://localhost:11434/api/tags
```

---

## Step 2: Pull llama3 Model
```bash
ollama pull llama3
```

This will download ~4.7GB. Verify:
```bash
ollama run llama3 "Say: ready"
```

---

## Step 3: Build the Custom Security Analyst Model
```bash
cd ollama/model-config/
ollama create security-analyst -f modelfile-security-analyst
```

Verify the model:
```bash
bash test-model.sh
```

Expected output: `STATUS: ALL TESTS PASSED`

---

## Step 4: Install Python Dependencies
```bash
cd ~/10-ai-soc-triage
pip install -r requirements.txt --break-system-packages
```

---

## Step 5: Configure .env File
```bash
cp .env.example .env
nano .env
```

Update these values:
```
ELASTIC_PASSWORD=<your Wazuh Elastic password from Project 1>
THEHIVE_API_KEY=<your TheHive API key from Project 1>
WAZUH_PASSWORD=<your Wazuh API password from Project 1>
API_KEY=<generate: openssl rand -hex 32>
JWT_SECRET=<generate: openssl rand -hex 64>
ABUSEIPDB_API_KEY=<register free at abuseipdb.com>
VIRUSTOTAL_API_KEY=<register free at virustotal.com>
```

---

## Step 6: Initialize Database
```bash
mkdir -p data
python3 -c "
import sqlite3
conn = sqlite3.connect('data/triage.db')
conn.execute('''CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, timestamp TEXT, status TEXT DEFAULT \"pending\",
    rule_level INTEGER, rule_description TEXT, agent_name TEXT,
    triage_result TEXT, final_verdict TEXT, thehive_case_id TEXT,
    created_at TEXT DEFAULT (datetime(\"now\")))''')
conn.execute('''CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT,
    correct INTEGER, actual_severity TEXT, actual_mitre TEXT,
    notes TEXT, created_at TEXT DEFAULT (datetime(\"now\")))''')
conn.commit()
print('Database initialized')
"
```

---

## Step 7: Start All Services

Open 4 terminals (or use tmux):

**Terminal 1 — API Server:**
```bash
cd ~/ai-soc-triage
uvicorn api.endpoints.main:app --host 0.0.0.0 --port 8000 --reload
```

**Terminal 2 — Alert Ingestor (poll mode):**
```bash
cd ~/ai-soc-triage
python3 scripts/ingestor.py --mode poll
```

**Terminal 3 — Triage Runner:**
```bash
cd ~/ai-soc-triage
python3 scripts/triage-runner.py
```

**Terminal 4 — Dashboard:**
```bash
firefox frontend/dashboard/index.html
```

---

## Step 8: Run Quick-Start Demo to Verify
```bash
bash demos/demo-video-script/quick-start-demo.sh
```

Expected output: 4 demo alerts triaged, all verdicts displayed.

---

## Step 9: Connect to Wazuh Webhook

In Wazuh Manager's `ossec.conf`, add:
```xml
<integration>
  <name>custom-webhook</name>
  <hook_url>http://localhost:9001/wazuh-webhook</hook_url>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

Start the ingestor in webhook mode:
```bash
python3 scripts/ingestor.py --mode webhook
```

---

## Step 10: Viewing Results in TheHive

1. Open TheHive at `http://localhost:9000`
2. Navigate to Cases
3. Filter by tag `ai-triage` to see AI-created cases
4. CRITICAL/HIGH alerts appear as cases with AI tasks
5. MEDIUM alerts appear as alerts (not full cases)

---

## Step 11: Reading the Dashboard

- **Stats Bar:** Alerts today / Triaged / Escalated / Avg response time / Accuracy
- **Alert Feed (left):** Real-time incoming alerts with severity color coding
  - Red = CRITICAL, Orange = HIGH, Yellow = MEDIUM, Blue = LOW
  - "AI Triaging..." spinner while model processes
  - Result appears inline when complete
- **Detail Panel (right):** Click any alert to see full triage detail
- **Performance Panel (bottom right):** Model accuracy, inference time, throughput

---

## Step 12: Collecting Analyst Feedback

After reviewing triage results in the dashboard:
1. Click ✓ Correct or ✗ Wrong in the detail panel
2. Run the feedback collector weekly:
```bash
python3 scripts/feedback-collector.py
```

Output saved to `demos/sample-outputs/feedback-report-<date>.md`

---

## Troubleshooting

### Ollama not responding
```bash
ps aux | grep ollama
ollama serve &
curl http://localhost:11434/api/tags
```

### JSON parse errors from model
- TriageChain retries up to 3 times automatically.
- If persistent, switch model: set `OLLAMA_MODEL=mistral` in `.env`
- Increase timeout: set `OLLAMA_TIMEOUT=60` in `.env`

### TheHive connection refused
```bash
curl http://localhost:9000
docker ps | grep thehive
docker start thehive
```

### Elasticsearch timeout
```bash
curl http://localhost:9200/_cluster/health
cd ~/01-HomeSOC-Enterprise && docker-compose up -d elasticsearch
```

### Dashboard not receiving updates
- Verify API: `curl http://localhost:8000/api/health`
- Check browser console for WebSocket errors
- Ensure API_KEY in `.env` matches what you enter in the browser prompt

---

## API Quick Reference
```bash
# Health check (no auth needed)
curl http://localhost:8000/api/health

# Get token
TOKEN=$(curl -s -X POST "http://localhost:8000/auth/token?api_key=$API_KEY" \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

# Triage a demo alert
curl -X POST http://localhost:8000/api/triage \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d @demos/sample-inputs/demo-alert-brute-force.json | python3 -m json.tool

# View stats
curl http://localhost:8000/api/stats \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# Interactive API docs
firefox http://localhost:8000/docs
```
