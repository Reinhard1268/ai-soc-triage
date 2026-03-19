# AI SOC Triage Assistant — System Architecture
## System Overview
```
                    ┌─────────────────────────────────────────────────────┐
                    │             10-ai-soc-triage System                 │
                    │                                                     │
  Wazuh Alerts ────►│  Ingestor ──► Alert Queue ──► Triage Runner        │
  (Project 1)       │                                    │                │
                    │                                    ▼                │
  Zeek Alerts ─────►│                            SOCAgent                 │
  (Project 5)       │                           /    |    \               │
                    │                      Triage  Enrich  Correlate     │
  Cloud Alerts ────►│                       Chain  Chain    Chain        │
  (Project 6)       │                          \    |    /               │
                    │                            LangChain                │
  YARA/Malware ────►│                               │                    │
  (Project 7)       │                            Ollama                  │
                    │                          (Llama3 Local)            │
  Phishing ────────►│                               │                    │
  (Project 8)       │                         Triage Result              │
                    │                          /         \               │
                    │                    TheHive       WebSocket         │
                    │                    (Project 1)   Dashboard         │
                    └─────────────────────────────────────────────────────┘
```

---

## Component Roles

### Ollama — Local LLM Inference Engine
- Runs Llama3 or Mistral locally on Kali Linux
- Exposes REST API at `http://localhost:11434`
- Custom `security-analyst` Modelfile configures:
  - temperature=0.1 for consistent outputs
  - SOC analyst system prompt baked in
  - JSON-only output format enforced

### LangChain — Orchestration Layer
- **TriageChain**: Sends alert to Ollama, parses JSON with 3-attempt retry logic
- **EnrichmentChain**: Fetches GeoIP, AbuseIPDB, VirusTotal, Elasticsearch context, then re-triages
- **CorrelationChain**: Groups multiple alerts and identifies attack chains
- **FPAnalysisChain**: Assesses false positive probability with auto-suppression above threshold

### SOCAgent — Main Orchestrator
- Coordinates all 4 chains in sequence
- Makes final verdict: ESCALATE / INVESTIGATE / AUTO-CLOSE
- Tracks accuracy metrics from analyst feedback
- Logs full decision trail for audit

### FastAPI — REST + WebSocket API
- Exposes `/api/triage`, `/api/triage/batch`, `/api/alerts`, `/api/stats`, `/api/health`
- WebSocket `/ws/alerts` for real-time dashboard streaming
- JWT authentication via Bearer token
- Per-IP rate limiting: 100 req/min, 10 concurrent triage requests

### Frontend Dashboard — Real-Time Analyst Interface
- Pure HTML/CSS/JavaScript — no framework dependencies
- WebSocket connection to FastAPI for live alert feed
- Shows severity, confidence, MITRE technique, recommended actions per alert
- Analyst feedback buttons feed accuracy tracking loop

### TheHive Integration
- CRITICAL/HIGH alerts → full TheHive case with AI summary + tasks
- MEDIUM alerts → TheHive alert (lighter weight)
- LOW/FP → logged only, no TheHive entry

---

## Data Flow
```
1.  Wazuh generates alert (rule from Project 2 Detection Engineering)
2.  Ingestor receives alert via Elasticsearch poll or webhook
3.  Alert validated (level >= MIN_ALERT_LEVEL) and deduplicated
4.  Alert placed in asyncio.Queue (max 100 items)
5.  Triage Runner worker picks up alert from queue
6.  SOCAgent.run(alert) executes:
    a. TriageChain    → Ollama llama3 → JSON triage result (3–5s)
    b. EnrichmentChain → GeoIP / VirusTotal / AbuseIPDB / Elastic context
    c. CorrelationChain → attack narrative if related alerts found
    d. FPAnalysisChain → fp_probability + auto-suppress if >= 0.85
    e. Final verdict: ESCALATE / INVESTIGATE / AUTO-CLOSE
7.  Result persisted to SQLite (data/triage.db)
8.  If ESCALATE/INVESTIGATE → TheHive case or alert created
9.  WebSocket broadcast → Dashboard updates in real time
10. Analyst reviews result, submits feedback (correct / incorrect)
11. feedback-collector.py generates weekly accuracy report
```

---

## Privacy Architecture — Why Local LLM

This project deliberately uses Ollama (local inference) instead of cloud AI APIs.

| Concern | Cloud API | Local Ollama |
|---------|-----------|-------------|
| Alert data leaves network | Yes | No |
| API costs | Per token | Free |
| Works air-gapped | No | Yes |
| PIPEDA compliance (Canada) | Complex | Straightforward |
| Latency | 1–3s + network | 3–5s local |
| Full prompt control | Limited | Complete |

---

## Integration Map — All 9 Previous Projects

| Project | Integration Point |
|---------|------------------|
| 01 HomeSOC-Enterprise | Wazuh alerts via Elasticsearch; TheHive case creation |
| 02 Detection Engineering | Sigma rule-triggered alerts are primary alert source |
| 03 SOAR Automation | Response panel buttons trigger Shuffle containment playbooks |
| 04 Threat Hunting | Response panel links to Kibana KQL hunt queries |
| 05 Zeek NSM | Zeek beaconing and DNS tunneling alerts triaged natively |
| 06 Cloud SOC Canada | AWS CloudTrail and Azure Sentinel alerts triaged; ca-central-1 |
| 07 Malware Analysis | YARA alerts enriched with VirusTotal hash lookups |
| 08 Phishing Simulation | Phishing macro execution alerts classified and actioned |
| 09 Vuln Management | Response panel links to Flask vulnerability dashboard |

---

## Performance Characteristics

| Metric | Value |
|--------|-------|
| Avg triage time (llama3) | 3–5 seconds |
| Avg triage time (mistral) | 2–4 seconds |
| Concurrent triage workers | 3 (TRIAGE_WORKERS in .env) |
| Max throughput | ~36–60 alerts/minute |
| Alert queue capacity | 100 (MAX_QUEUE_SIZE in .env) |
| JSON parse success rate | >99% with 3-attempt retry |
| RAM usage (llama3) | ~8GB |
| RAM usage (mistral) | ~6GB |

---

## Scaling Considerations

- Increase `TRIAGE_WORKERS` in `.env` to scale throughput (limited by Ollama concurrency)
- Use `llama3:70b` for higher accuracy if you upgrade to 64GB+ RAM
- Replace asyncio.Queue with Redis for multi-host distributed deployment
- Add Celery workers for horizontal scaling across multiple GPU machines

---

## Future Enhancements

- Fine-tune llama3 on your labeled-outputs for domain-specific accuracy
- MITRE ATT&CK Navigator layer export from triage results
- Slack/Teams push notification on CRITICAL verdicts
- Auto-trigger Project 4 hunt queries when correlation detects attack chain
- Weekly model accuracy drift detection and alerting
