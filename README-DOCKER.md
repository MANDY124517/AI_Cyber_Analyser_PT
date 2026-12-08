# CyberTriage AI — Production Docker Deployment Guide (v3.0.0)

This repository builds a self-contained, hardened **3-stage multi-stage Docker image** (`cybertriage-ai:3.0.0`) on `python:3.14-slim`, running as non-root user `appuser` (`UID 10001`), with **both** the trained calibrated XGBoost ML classifier and the **Ollama (`0.6.8`) + `qwen2.5:7b`** local LLM baked into the image.

---

## 1. Architecture & Optimization Highlights

- **3-stage multi-stage build ([Dockerfile](Dockerfile)):**
  - Stage 1 (`py-builder` on `python:3.14-slim`): Installs pinned production dependencies ([requirements-prod.txt](requirements-prod.txt)) and ML stack ([requirements-ml.txt](requirements-ml.txt)) into `/opt/venv`, strips `pip`, and deletes `__pycache__`/`.pyc`/test caches.
  - Stage 2 (`ollama-pull` on `ollama/ollama:0.6.8`): Starts a temporary Ollama daemon during build and pulls `OLLAMA_MODEL` (`qwen2.5:7b` by default) into `/opt/ollama/models`.
  - Stage 3 (`runtime` on `python:3.14-slim`): Copies `/opt/venv`, `/bin/ollama`, CPU-only `/usr/lib/ollama/*.so` (stripping ~3.2 GB of unused CUDA v11/v12 GPU libraries), `/opt/ollama/models`, application code, and pre-trained ML artifacts (`logs/fp_model.json`, `logs/models/fp_classifier.joblib`).
- **Pre-trained ML + Local LLM persistence ([entrypoint.sh](entrypoint.sh)):** Seeds `/app/defaults/ml/*` into `/app/logs/` on first boot if missing from a mounted volume, launches `ollama serve` on `127.0.0.1:11434`, waits until ready using Python `urllib.request`, runs `uvicorn api.server:app`, and forwards `SIGTERM`/`SIGINT` cleanly to both processes.
- **Lean build context ([.dockerignore](.dockerignore)):** Excludes `.venv/`, `.git/`, `tests/`, `ai_advisory/tests/`, `docs/`, `data/training/`, `benchmark/results/`, and runtime log clutter while explicitly preserving `logs/fp_model.json` and `logs/models/fp_classifier.joblib`.
- **Container security:** Non-root execution (`10001:10001`), root-owned read-only application code, explicit writable volumes (`/app/logs`, `/app/data`, `/app/ai_advisory/data`, `/app/benchmark/results`, `/opt/ollama/models`), read-only container rootfs (`read_only: true`) with `tmpfs` `/tmp`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, Python `HEALTHCHECK` (no `curl`/`wget`), and fail-closed `ENV=production` API auth (`API_AUTH_TOKEN` required).

---

## 2. Quick Start (Docker Compose — Recommended)

### Step 1: Configure `.env`
Copy `.env.example` to `.env` and configure secrets:

```bash
cp .env.example .env
# Edit .env and set:
#   API_AUTH_TOKEN=<strong-random-token>
#   SESSION_SIGNING_SECRET=<random-32byte-secret>
#   Optional: RESEND_API_KEY / SMTP_USER / SMTP_PASSWORD, GEMINI_API_KEY, OPENAI_API_KEY
```

> **Note:** Running embedded `qwen2.5:7b` inference requires sufficient RAM. `docker-compose.yml` defaults to `CONTAINER_MEMORY_LIMIT=8G` and `CONTAINER_CPU_LIMIT=4.0`.

### Step 2: Build and Start (`cybertriage-ai:3.0.0`)
```bash
docker compose build
docker compose up -d
```

Access the console at **http://localhost:8000** (or **http://127.0.0.1:8000**) and verify health:
```bash
curl http://127.0.0.1:8000/health
```

### Optional Build Arguments
- **Override embedded Ollama model at build time:**
  ```bash
  docker build --build-arg OLLAMA_MODEL=qwen2.5:7b -t cybertriage-ai:3.0.0 .
  ```
- **Also bake Granite Guardian (`OLLAMA_GUARDIAN_MODEL`) into the image:**
  ```bash
  docker build --build-arg OLLAMA_GUARDIAN_MODEL=ibm/granite3-guardian:8b -t cybertriage-ai:3.0.0 .
  ```
- **Build without ML packages (pure-Python L2 fallback only):**
  ```bash
  docker build --build-arg INSTALL_ML=false -t cybertriage-ai:3.0.0-noml .
  ```

---

## 3. Standalone Docker CLI Commands

### Run (Hardened Runtime Flags)
```bash
docker run -d \
  --name cybertriage-soc \
  -p 8000:8000 \
  --memory 8g \
  --cpus 4.0 \
  --read-only \
  --tmpfs /tmp:size=256m,nosuid,nodev \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -e ENV=production \
  -e HOME=/tmp/ollama-home \
  -e OLLAMA_MODELS=/opt/ollama/models \
  -e OLLAMA_HOST=http://127.0.0.1:11434 \
  -e LLM_PROVIDER=ollama \
  -e USE_OLLAMA=true \
  -e OLLAMA_MODEL=qwen2.5:7b \
  -e API_AUTH_TOKEN="your-strong-secret-token" \
  -v cybertriage_logs:/app/logs \
  -v cybertriage_data:/app/data \
  -v cybertriage_intel:/app/ai_advisory/data \
  -v cybertriage_ollama:/opt/ollama/models \
  cybertriage-ai:3.0.0
```

### Inspect, Logs, Ollama & CLI Usage
```bash
docker image ls cybertriage-ai
docker history cybertriage-ai:3.0.0
docker inspect --format '{{.State.Health.Status}}' cybertriage-soc
docker logs -f cybertriage-soc

# Check embedded Ollama model inside the container:
docker exec cybertriage-soc ollama list

# Run CLI commands inside the running container:
docker exec cybertriage-soc python cli.py list
```

### Graceful Stop & Cleanup
```bash
docker compose down
# To remove persistent volumes as well:
# docker compose down -v
```
