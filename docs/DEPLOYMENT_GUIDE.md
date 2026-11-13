# CyberTriage Enterprise Deployment & Distribution Guide

This document details how to package, deploy, and distribute the **CyberTriage AI** platform so that anyone can use it out-of-the-box without needing to install, configure, or run Ollama or local LLMs manually.

---

## 1. Zero-Setup Bundled Architecture

The deployment container bundles everything inside a self-contained runtime:
1. **FastAPI & Enterprise Web Console** (Serving on port `8000`)
2. **Embedded Ollama Runtime** (Running headless on `127.0.0.1:11434`)
3. **Automated Model Manager** (`hermes3:3b` verified & pre-cached in container volume)
4. **Clean Production Queue** (Zero mock or demo data; ready for direct scanner ingestion)

```
┌─────────────────────────────────────────────────────────────────┐
│                    Self-Contained Container                     │
│                                                                 │
│  ┌───────────────────────┐         ┌─────────────────────────┐  │
│  │ CyberTriage Console   │ <=====> │  Ollama Server Engine   │  │
│  │ (FastAPI / Static UI) │ (HTTP)  │  (Model: hermes3:3b)    │  │
│  │ Port: 8000            │         │  Port: 11434 (Internal) │  │
│  └───────────────────────┘         └─────────────────────────┘  │
│             ▲                                                   │
│             │ (Port 8000)                                       │
└─────────────┼───────────────────────────────────────────────────┘
              │
        [End User Browser / API]
```

---

## 2. One-Command Deployment Options

### Option A: Docker Compose (Recommended for Any Host/Server)

Run the entire platform with one command:
```bash
docker compose up -d --build
```
* The container automatically initializes Ollama, verifies the `hermes3:3b` model weights into a persistent Docker volume, and launches the web console.
* Access the console immediately at: `http://localhost:8000` (or `http://your-server-ip:8000`).
* **Zero pre-requisites** for the end user: no local Ollama installation required.

To stop the service:
```bash
docker compose down
```

---

### Option B: Standalone Docker Run

Build and run the single self-contained Docker image:

```bash
# 1. Build the image
docker build -t cybertriage-ai .

# 2. Run the container
docker run -d \
  --name cybertriage-app \
  -p 8000:8000 \
  -v cybertriage_models:/root/.ollama \
  cybertriage-ai
```

---

### Option C: Cloud Deployment (Cloud Run / AWS ECS / Render / Railway)

Because the container listens on `PORT 8000` (configurable via `$PORT`) and responds to HTTP health checks on `0.0.0.0`, it can be pushed directly to container registries and deployed to any cloud provider:

1. **Google Cloud Run**:
   ```bash
   gcloud builds submit --tag gcr.io/YOUR_PROJECT_ID/cybertriage-ai
   gcloud run deploy cybertriage-ai \
     --image gcr.io/YOUR_PROJECT_ID/cybertriage-ai \
     --platform managed \
     --port 8000 \
     --memory 4Gi \
     --cpu 2 \
     --allow-unauthenticated
   ```

2. **AWS ECS / App Runner / DigitalOcean App Platform**:
   * Deploy using the `Dockerfile` with 4GB+ RAM allocated for the 3B parameter model.

---

## 3. Ingesting Real Security Findings

The platform starts completely clean without any mock or demo data. Security teams can ingest findings via multiple workflows:

1. **Interactive UI Ingest**: Click **Import JSON** in the top navigation bar to paste or upload finding payloads from Trivy, OWASP ZAP, Snyk, Burp Suite, or custom scanners.
2. **REST API Batch Ingest**:
   ```bash
   curl -X POST http://localhost:8000/api/findings/import \
     -H "Content-Type: application/json" \
     -d '[{
       "title": "Public S3 Bucket Leaking Customer PII",
       "severity": "CRITICAL",
       "category": "Cloud Security",
       "asset": "s3://corp-customer-records",
       "evidence": {"policy": "Principal: *", "action": "s3:GetObject"}
     }]'
   ```
3. **Custom Sandbox**: Click **Custom Finding** in the top toolbar to test and analyze ad-hoc vulnerability telemetry.

---

## 4. Configuration Reference

| Environment Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8000` | Port for the web interface and API |
| `HOST` | `0.0.0.0` | Network binding interface |
| `LLM_PROVIDER` | `ollama` | AI reasoning provider (`ollama`, `gemini`, `openai`, `anthropic`, `expert-engine`) |
| `OLLAMA_HOST` | `http://127.0.0.1:11434` | Internal URL to Ollama server |
| `OLLAMA_MODEL` | `hermes3:3b` | Target LLM model weights |
| `ALLOW_MOCK_FALLBACK` | `false` | Strict live inference enforcement (no mock fallback on model errors) |
