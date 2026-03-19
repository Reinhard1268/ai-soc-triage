# Ollama Models — AI SOC Triage Assistant

This directory documents the local LLM models used by Project 10.
All inference runs locally — zero data leaves your environment.

---

## Why Local LLM?

- **Zero data exfiltration** — alerts never leave your lab
- **No API costs** — run unlimited inferences for free
- **Air-gap compatible** — works fully offline after model pull
- **Full control** — tune temperature, context, stop sequences
- **Privacy-first** — PIPEDA-compliant for Canadian environments

---

## Install Ollama on Kali Linux
```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Verify installation:
```bash
ollama --version
ollama serve &
```

Ollama will listen on `http://localhost:11434` by default.

---

## Recommended Models

### llama3 — RECOMMENDED
- Best balance of speed and accuracy for SOC triage
- Response time: ~3–5 seconds on 32GB RAM
- Context window: 8192 tokens
- Pull command:
```bash
ollama pull llama3
```

### mistral — FASTER ALTERNATIVE
- ~20% faster than llama3, slightly less accurate
- Good for high-volume alert environments
- Pull command:
```bash
ollama pull mistral
```

### llama3:70b — HIGHEST QUALITY
- Best triage accuracy, requires 64GB RAM minimum
- Not suitable for your current 32GB setup
- Pull command (only if you upgrade RAM):
```bash
ollama pull llama3:70b
```

---

## Memory Requirements

| Model       | RAM Required | Recommended    |
|-------------|-------------|----------------|
| llama3      | ~8GB        | ✅ Your setup  |
| mistral     | ~6GB        | ✅ Your setup  |
| llama3:70b  | ~48GB       | ❌ Need 64GB   |

---

## Verify Model is Working
```bash
ollama run llama3 "Respond only with: OK"
```

Expected output: `OK`

Test JSON output:
```bash
ollama run llama3 "Return only this JSON: {\"status\": \"ok\"}"
```

---

## Build the Custom Security Analyst Model
```bash
cd ollama/model-config/
ollama create security-analyst -f modelfile-security-analyst
```

Verify:
```bash
bash test-model.sh
```

---

## How to Switch Models in This Project

Edit `.env`:
```
OLLAMA_MODEL=mistral
```

Or pass at runtime:
```bash
OLLAMA_MODEL=mistral uvicorn api.endpoints.main:app --reload
```

---

## Integration With Previous Projects

This project uses Ollama to triage alerts from:
- **Project 1** (HomeSOC): Wazuh alerts via Elasticsearch
- **Project 2** (Detection Engineering): Sigma rule-triggered alerts
- **Project 5** (Zeek NSM): Network anomaly alerts
- **Project 6** (Cloud SOC): AWS/Azure cloud alerts
- **Project 7** (Malware Analysis): YARA-triggered alerts
- **Project 8** (Phishing Simulation): Phishing detection alerts
