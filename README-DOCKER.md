# CyberTriage AI — Production Docker Deployment Guide

This repository uses a hardened **2-stage multi-stage Docker build** built on `python:3.14-slim`, running as non-root user `appuser` (`UID 10001`), with optional ML (`INSTALL_ML=true`) and an optional containerized Ollama sidecar profile.

---

## 1. Architecture & Optimization Highlights

- **Multi-stage isolation:** Stage 1 (`builder`) installs pinned runtime dependencies ([requirements-prod.txt](requirements-prod.txt)) into an isolated `/opt/venv`, excludes dev tools (`pytest`), strips `pip`, and deletes `__pycache__`/`.pyc` artifacts before copying `/opt/venv` into Stage 2 (`runtime`).
- **Decoupled LLM runtime:** Ollama (`4+ GB`) is decoupled from the FastAPI application image and offered as an opt-in Docker Compose profile (`--profile local-llm`).
- **Lean build context (`.dockerignore`):** Excludes `.venv/`, `.git/`, `tests/`, `ai_advisory/tests/`, `docs/`, `logs/`, `data/training/`, `benchmark/results/`, and generated report files.
- **Minimal runtime OS footprint:** Built-in Python `urllib.request` `HEALTHCHECK` removes the need for `curl`/`wget`; `libgomp1` is installed only when `INSTALL_ML=true`.
- **Container security:** Non-root execution (`10001:10001`), root-owned read-only application code, explicit writable volume mounts (`/app/logs`, `/app/data`, `/app/ai_advisory/data`, `/app/benchmark/results`), read-only container rootfs (`read_only: true`) with `tmpfs` `/tmp`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, exec-form PID 1 `uvicorn` for `SIGTERM` graceful shutdown, and fail-closed `ENV=production` API auth (`API_AUTH_TOKEN` required).

---

## 2. Quick Start (Docker Compose — Recommended)

### Step 1: Configure `.env`
Copy the environment template and set a strong secret token before starting:

```bash
cp .env.example .env
# Edit .env and set:
#   API_AUTH_TOKEN=<strong-random-token>
#   SESSION_SIGNING_SECRET=<random-32byte-secret>
#   Optional: RESEND_API_KEY / SMTP_USER / SMTP_PASSWORD, GEMINI_API_KEY, OPENAI_API_KEY
```

### Step 2: Build and Start (Core Lightweight Mode)
```bash
docker compose build
docker compose up -d
```
Access the console at **http://127.0.0.1:8000** and check `/health`:
```bash
curl http://127.0.0.1:8000/health
```

### Step 3: Optional Modes
- **With full XGBoost / scikit-learn ML pipeline (`INSTALL_ML=true`):**
  ```bash
  INSTALL_ML=true docker compose build
  INSTALL_ML=true docker compose up -d
  ```
- **With containerized local Ollama sidecar (`local-llm` profile):**
  ```bash
  OLLAMA_HOST=http://ollama:11434 LLM_PROVIDER=ollama USE_OLLAMA=true docker compose --profile local-llm up -d
  docker exec cybertriage-ollama ollama pull qwen2.5:7b
  ```

---

## 3. Standalone Docker CLI Commands

### Build
```bash
# Minimal core production image (uses pure-Python L2 FP classifier fallback)
docker build -t cybertriage-ai:2.0.0 .

# Full ML production image (includes scikit-learn + xgboost + pandas + joblib)
docker build --build-arg INSTALL_ML=true -t cybertriage-ai:2.0.0-ml .
```

### Run (Hardened Runtime Flags)
```bash
docker run -d \
  --name cybertriage-soc \
  -p 127.0.0.1:8000:8000 \
  --read-only \
  --tmpfs /tmp:size=64m,noexec,nosuid,nodev \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -e ENV=production \
  -e API_AUTH_TOKEN="your-strong-secret-token" \
  -v cybertriage_logs:/app/logs \
  -v cybertriage_data:/app/data \
  -v cybertriage_intel:/app/ai_advisory/data \
  cybertriage-ai:2.0.0
```

### Inspect, Logs & CLI Usage
```bash
docker image ls cybertriage-ai
docker history cybertriage-ai:2.0.0
docker inspect --format '{{.State.Health.Status}}' cybertriage-soc
docker logs -f cybertriage-soc

# Run CLI commands inside the running container:
docker exec cybertriage-soc python cli.py list
```

### Graceful Stop & Cleanup
```bash
docker compose down
# To remove persistent volumes as well:
# docker compose down -v
```
