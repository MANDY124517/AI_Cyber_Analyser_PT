#!/bin/sh
set -eu

mkdir -p /app/logs/models /app/logs/dispatches /tmp/ollama-home

# Seed pre-trained calibrated XGBoost model into persistent volume on first boot
if [ ! -f /app/logs/models/fp_classifier.joblib ] && [ -f /app/defaults/ml/models/fp_classifier.joblib ]; then
    cp /app/defaults/ml/models/fp_classifier.joblib /app/logs/models/fp_classifier.joblib
fi
if [ ! -f /app/logs/fp_model.json ] && [ -f /app/defaults/ml/fp_model.json ]; then
    cp /app/defaults/ml/fp_model.json /app/logs/fp_model.json
fi

OLLAMA_PID=""
UVICORN_PID=""

cleanup() {
    if [ -n "${UVICORN_PID}" ]; then
        kill -TERM "${UVICORN_PID}" 2>/dev/null || true
    fi
    if [ -n "${OLLAMA_PID}" ]; then
        kill -TERM "${OLLAMA_PID}" 2>/dev/null || true
    fi
}
trap cleanup TERM INT

# Start embedded Ollama server if enabled
if [ "${USE_OLLAMA:-true}" = "true" ] || [ "${LLM_PROVIDER:-ollama}" = "ollama" ]; then
    echo "[*] Starting embedded Ollama runtime (OLLAMA_MODELS=${OLLAMA_MODELS:-/opt/ollama/models})..."
    ollama serve > /app/logs/ollama.log 2>&1 &
    OLLAMA_PID=$!

    python -c "
import time, urllib.request, sys
for _ in range(30):
    try:
        if urllib.request.urlopen('http://127.0.0.1:11434/api/tags', timeout=1).status == 200:
            sys.exit(0)
    except Exception:
        time.sleep(0.5)
sys.exit(1)
" && echo "[+] Embedded Ollama engine ready." || echo "[!] Warning: Ollama did not respond within 15s; continuing with fallback."
fi

PORT="${PORT:-8000}"
HOST="${HOST:-0.0.0.0}"
echo "[*] Starting CyberTriage AI v3 server on http://${HOST}:${PORT}..."
uvicorn api.server:app --host "${HOST}" --port "${PORT}" --proxy-headers --no-server-header &
UVICORN_PID=$!

set +e
wait "${UVICORN_PID}"
EXIT_CODE=$?
cleanup
if [ -n "${OLLAMA_PID}" ]; then
    wait "${OLLAMA_PID}" 2>/dev/null || true
fi
exit "${EXIT_CODE}"
