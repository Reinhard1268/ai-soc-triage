# AI SOC Triage Assistant — API Documentation
## Base URL: `http://localhost:8000`

## Authentication

All endpoints except `/api/health` require a Bearer JWT token.

**Get a token:**
```bash
curl -X POST "http://localhost:8000/auth/token?api_key=YOUR_API_KEY"
```

**Response:**
```json
{
  "access_token": "eyJ...",
  "token_type": "bearer",
  "expires_in": 86400
}
```

**Use the token in subsequent requests:**
```bash
curl -H "Authorization: Bearer eyJ..." http://localhost:8000/api/stats
```

---

## Endpoints

### POST /api/triage
Triage a single Wazuh alert through the full AI pipeline.

**Request body:**
```json
{
  "id": "alert-001",
  "@timestamp": "2024-11-15T02:34:12.000Z",
  "rule": { "id": "5710", "level": 12, "description": "SSH brute force" },
  "agent": { "name": "web-server-01", "ip": "192.168.1.50" },
  "data": { "srcip": "45.33.32.156", "dstport": "22" },
  "full.log": "Accepted password for root from 45.33.32.156"
}
```

**Response:**
```json
{
  "alert_id": "alert-001",
  "final_verdict": "ESCALATE",
  "severity": "HIGH",
  "triage_result": {
    "severity": "HIGH",
    "confidence": 0.94,
    "classification": "SSH Brute Force — Successful Root Login",
    "mitre_technique": "T1110.001",
    "mitre_technique_name": "Password Guessing",
    "summary": "A brute force SSH attack from 45.33.32.156 successfully authenticated as root...",
    "recommended_actions": ["1. Isolate web-server-01...", "2. Reset root password..."],
    "escalate_to_human": true,
    "is_false_positive": false,
    "fp_probability": 0.03,
    "triage_time_seconds": 4.2
  },
  "thehive_case_id": "~124",
  "pipeline_stages": ["triage", "enrichment", "fp_analysis", "thehive_push"],
  "total_pipeline_time_seconds": 6.8
}
```

---

### POST /api/triage/batch
Triage up to 50 alerts concurrently.

**Request body:**
```json
{
  "alerts": [ { ...alert1... }, { ...alert2... } ]
}
```

**Response:**
```json
{
  "results": [ { ...triage_result_1... }, { ...triage_result_2... } ]
}
```

---

### GET /api/alerts
List triaged alerts with optional status filter and pagination.

**Query parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| status | string | none | Filter: `pending`, `triaged`, `escalated` |
| limit | int | 20 | Results per page (max 100) |
| offset | int | 0 | Pagination offset |

**Example:**
```bash
curl "http://localhost:8000/api/alerts?status=triaged&limit=10&offset=0" \
  -H "Authorization: Bearer TOKEN"
```

---

### GET /api/alerts/{alert_id}
Get a single alert with full triage detail.
```bash
curl http://localhost:8000/api/alerts/alert-001 \
  -H "Authorization: Bearer TOKEN"
```

---

### POST /api/alerts/{alert_id}/feedback
Submit analyst feedback on triage accuracy.

**Request body:**
```json
{
  "correct": true,
  "actual_severity": null,
  "actual_mitre": null,
  "notes": "Confirmed brute force — AI verdict was correct"
}
```

**Response:**
```json
{ "status": "feedback recorded", "alert_id": "alert-001" }
```

---

### GET /api/stats
Get performance statistics for the triage system.

**Response:**
```json
{
  "alerts_today": 42,
  "triaged_today": 40,
  "escalated_today": 28,
  "avg_triage_time_seconds": 4.3,
  "accuracy_rate": 0.94,
  "false_positive_rate": null,
  "queue_depth": 2,
  "model_name": "security-analyst"
}
```

---

### GET /api/health
Health check — no authentication required.
```bash
curl http://localhost:8000/api/health
```

**Response:**
```json
{
  "status": "ok",
  "ollama": "ok",
  "elasticsearch": "ok",
  "thehive": "ok",
  "wazuh": "ok",
  "uptime_seconds": 3600.0,
  "alerts_processed": 42
}
```

---

## WebSocket — /ws/alerts

Real-time alert stream for the dashboard. No authentication required for WebSocket.

**Connect (JavaScript):**
```javascript
const ws = new WebSocket('ws://localhost:8000/ws/alerts');
ws.onmessage = (event) => {
  const data = JSON.parse(event.data);
  console.log(data);
};
```

**Events pushed by server:**
```json
{ "event": "alert_received", "alert_id": "alert-001" }
{ "event": "triage_complete", "alert_id": "alert-001", "result": { ... } }
```

---

## Error Reference

| Code | Meaning | Common Cause |
|------|---------|-------------|
| 401 | Unauthorized | Invalid or expired JWT token |
| 400 | Bad Request | Invalid alert JSON or batch > 50 alerts |
| 404 | Not Found | Alert ID does not exist in database |
| 429 | Too Many Requests | Rate limit exceeded (100/min or 10 concurrent triage) |
| 500 | Internal Server Error | Ollama unreachable or model error — check logs |

---

## Python Client Example
```python
import requests

BASE = "http://localhost:8000"
API_KEY = "your-api-key-from-env"

# Step 1: Get auth token
token = requests.post(
    f"{BASE}/auth/token?api_key={API_KEY}"
).json()["access_token"]

headers = {"Authorization": f"Bearer {token}"}

# Step 2: Triage a single alert
alert = {
    "id": "test-001",
    "@timestamp": "2024-11-20T02:00:00Z",
    "rule": {"id": "5710", "level": 12, "description": "SSH brute force"},
    "agent": {"name": "server-01", "ip": "192.168.1.50"},
    "data": {"srcip": "45.33.32.156", "dstport": "22"}
}

result = requests.post(
    f"{BASE}/api/triage",
    json=alert,
    headers=headers
).json()

print(f"Verdict  : {result['final_verdict']}")
print(f"Severity : {result['severity']}")
print(f"TheHive  : {result.get('thehive_case_id', 'N/A')}")

# Step 3: Submit analyst feedback
requests.post(
    f"{BASE}/api/alerts/test-001/feedback",
    json={"correct": True, "notes": "Confirmed SSH brute force"},
    headers=headers
)

# Step 4: Pull stats
stats = requests.get(f"{BASE}/api/stats", headers=headers).json()
print(f"Accuracy : {stats.get('accuracy_rate', 'N/A')}")
```

---

## curl Quick Reference
```bash
# Set token once
export TOKEN=$(curl -s -X POST \
  "http://localhost:8000/auth/token?api_key=$API_KEY" \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

# Triage brute force demo
curl -s -X POST http://localhost:8000/api/triage \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d @demos/sample-inputs/demo-alert-brute-force.json | python3 -m json.tool

# Triage batch
curl -s -X POST http://localhost:8000/api/triage/batch \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"alerts": []}' | python3 -m json.tool

# List last 5 triaged alerts
curl -s "http://localhost:8000/api/alerts?status=triaged&limit=5" \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# Health check
curl -s http://localhost:8000/api/health | python3 -m json.tool

# Stats
curl -s http://localhost:8000/api/stats \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
```
