# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Python Dependency Builder (Core + Calibrated XGBoost / scikit-learn)
# ==============================================================================
FROM python:3.14-slim AS py-builder

ARG INSTALL_ML=true

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

COPY requirements-prod.txt requirements-ml.txt ./

RUN pip install --no-cache-dir -r requirements-prod.txt && \
    if [ "${INSTALL_ML}" = "true" ]; then \
        pip install --no-cache-dir -r requirements-ml.txt; \
    fi && \
    pip uninstall -y pip && \
    find /opt/venv -type d -name "__pycache__" -prune -exec rm -rf {} + && \
    find /opt/venv -type f \( -name "*.pyc" -o -name "*.pyo" \) -delete


# ==============================================================================
# Stage 2: Ollama Model Puller (isolates download & strips 3.2 GB CUDA libs)
# ==============================================================================
FROM ollama/ollama:0.6.8 AS ollama-pull

ARG OLLAMA_MODEL=qwen2.5:7b
ARG OLLAMA_GUARDIAN_MODEL=

ENV OLLAMA_MODELS=/opt/ollama/models

RUN mkdir -p "${OLLAMA_MODELS}" && \
    ollama serve > /tmp/ollama-pull.log 2>&1 & \
    PID=$! && \
    until ollama list > /dev/null 2>&1; do sleep 1; done && \
    echo "Pulling primary Ollama model: ${OLLAMA_MODEL}" && \
    ollama pull "${OLLAMA_MODEL}" && \
    if [ -n "${OLLAMA_GUARDIAN_MODEL}" ]; then \
        echo "Pulling guardian model: ${OLLAMA_GUARDIAN_MODEL}" && \
        ollama pull "${OLLAMA_GUARDIAN_MODEL}"; \
    fi && \
    kill "${PID}" && wait "${PID}" || true


# ==============================================================================
# Stage 3: Hardened Self-Contained v3 Production Runtime (ML + Ollama CPU)
# ==============================================================================
FROM python:3.14-slim AS runtime

ARG INSTALL_ML=true

LABEL org.opencontainers.image.title="CyberTriage AI" \
      org.opencontainers.image.description="Self-Contained AI Security Finding Intelligence (XGBoost ML + Embedded Ollama)" \
      org.opencontainers.image.version="3.0.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    ENV=production \
    HOST=0.0.0.0 \
    PORT=8000 \
    HOME=/tmp/ollama-home \
    OLLAMA_MODELS=/opt/ollama/models \
    OLLAMA_HOST=http://127.0.0.1:11434 \
    LLM_PROVIDER=ollama \
    USE_OLLAMA=true

# Minimal runtime libs only (libgomp1 for XGBoost, libstdc++6 for Ollama CPU runners)
RUN apt-get update && \
    apt-get install -y --no-install-recommends libstdc++6 && \
    if [ "${INSTALL_ML}" = "true" ]; then \
        apt-get install -y --no-install-recommends libgomp1; \
    fi && \
    rm -rf /var/lib/apt/lists/*

# Non-root runtime user
RUN groupadd --system --gid 10001 appgroup && \
    useradd --system --uid 10001 --gid appgroup --home-dir /app --shell /usr/sbin/nologin appuser

WORKDIR /app

# Copy isolated Python venv, CPU-only Ollama binary/libs (~36MB vs 3.2GB CUDA), and baked model
COPY --from=py-builder /opt/venv /opt/venv
COPY --from=ollama-pull /bin/ollama /usr/local/bin/ollama
COPY --from=ollama-pull /usr/lib/ollama/*.so /usr/lib/ollama/
COPY --from=ollama-pull --chown=10001:10001 /opt/ollama/models /opt/ollama/models

# Copy application source & static assets
COPY models.py cli.py ./
COPY --chmod=755 entrypoint.sh ./entrypoint.sh
COPY api/ ./api/
COPY pipeline/ ./pipeline/
COPY grounding/ ./grounding/
COPY schema/ ./schema/
COPY ai_advisory/ ./ai_advisory/
COPY benchmark/ ./benchmark/
COPY static/ ./static/
COPY data/findings.json ./data/findings.json

# Bake pre-trained calibrated XGBoost ML artifacts into read-only defaults & initial writable logs
COPY logs/fp_model.json ./defaults/ml/fp_model.json
COPY logs/models/fp_classifier.joblib ./defaults/ml/models/fp_classifier.joblib

RUN mkdir -p /app/logs/models /app/logs/dispatches /app/benchmark/results /app/ai_advisory/data /app/data && \
    cp /app/defaults/ml/fp_model.json /app/logs/fp_model.json && \
    cp /app/defaults/ml/models/fp_classifier.joblib /app/logs/models/fp_classifier.joblib && \
    chown -R appuser:appgroup /app/logs /app/benchmark/results /app/ai_advisory/data /app/data && \
    chmod -R a+rX /app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD ["python", "-c", "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"]

ENTRYPOINT ["./entrypoint.sh"]
