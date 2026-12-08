# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Dependency Builder (isolates pip/wheel tools from final runtime)
# ==============================================================================
FROM python:3.14-slim AS builder

ARG INSTALL_ML=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

COPY requirements-prod.txt requirements-ml.txt ./

# Install core runtime dependencies without dev tooling (pytest), then remove pip & caches
RUN pip install --no-cache-dir -r requirements-prod.txt && \
    if [ "${INSTALL_ML}" = "true" ]; then \
        pip install --no-cache-dir -r requirements-ml.txt; \
    fi && \
    pip uninstall -y pip && \
    find /opt/venv -type d -name "__pycache__" -prune -exec rm -rf {} + && \
    find /opt/venv -type f \( -name "*.pyc" -o -name "*.pyo" \) -delete


# ==============================================================================
# Stage 2: Minimal Hardened Production Runtime
# ==============================================================================
FROM python:3.14-slim AS runtime

ARG INSTALL_ML=false

LABEL org.opencontainers.image.title="CyberTriage AI" \
      org.opencontainers.image.description="Deterministic Security Finding Intelligence & Advisory Platform" \
      org.opencontainers.image.version="2.0.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    ENV=production \
    HOST=0.0.0.0 \
    PORT=8000

# Install GNU OpenMP runtime only when XGBoost ML support is enabled
RUN if [ "${INSTALL_ML}" = "true" ]; then \
        apt-get update && \
        apt-get install -y --no-install-recommends libgomp1 && \
        rm -rf /var/lib/apt/lists/*; \
    fi

# Create non-root system user/group before copying application artifacts
RUN groupadd --system --gid 10001 appgroup && \
    useradd --system --uid 10001 --gid appgroup --home-dir /app --shell /usr/sbin/nologin appuser

WORKDIR /app

# Copy isolated virtualenv from builder
COPY --from=builder /opt/venv /opt/venv

# Copy only required production source modules, assets, and seed catalog
COPY models.py cli.py ./
COPY api/ ./api/
COPY pipeline/ ./pipeline/
COPY grounding/ ./grounding/
COPY schema/ ./schema/
COPY ai_advisory/ ./ai_advisory/
COPY benchmark/ ./benchmark/
COPY static/ ./static/
COPY data/findings.json ./data/findings.json

# Create explicit writable state directories for non-root user; keep code root-owned
RUN mkdir -p /app/logs/models /app/logs/dispatches /app/benchmark/results /app/ai_advisory/data /app/data && \
    chown -R appuser:appgroup /app/logs /app/benchmark/results /app/ai_advisory/data /app/data && \
    chmod -R a+rX /app

USER 10001:10001

EXPOSE 8000

# Dependency-free Python healthcheck (no curl/wget in runtime image)
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"]

# Exec-form PID 1 entrypoint for clean SIGTERM graceful shutdown
CMD ["uvicorn", "api.server:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
