# ==============================================================================
# CyberTriage Enterprise AI - Self-Contained Production Dockerfile
# Bundles Python 3.14 + FastAPI + ML stack + Ollama & LLM Model (qwen2.5:7b)
# ==============================================================================

FROM python:3.14-slim

# Install system dependencies & tools for Ollama installation
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    procps \
    zstd \
    && rm -rf /var/lib/apt/lists/*

# Install Ollama binary
RUN curl -fsSL https://ollama.com/install.sh | sh

# Pre-download and bake the primary LLM model (qwen2.5:7b) directly into the image layer
RUN ollama serve > /dev/null 2>&1 & \
    PID=$! && \
    while ! curl -s http://127.0.0.1:11434/api/tags > /dev/null 2>&1; do sleep 1; done && \
    ollama pull qwen2.5:7b && \
    kill $PID

WORKDIR /app

# Install Python core and optional ML requirements
COPY requirements.txt requirements-ml.txt ./
ARG INSTALL_ML=true
RUN pip install --no-cache-dir -r requirements.txt && \
    if [ "${INSTALL_ML}" = "true" ]; then pip install --no-cache-dir -r requirements-ml.txt; fi

# Copy application codebase
COPY . .

# Set execution permissions on startup script
RUN chmod +x entrypoint.sh

# Configure environment defaults for standalone production deployment
ENV PYTHONUNBUFFERED=1 \
    PORT=8000 \
    HOST=0.0.0.0 \
    LLM_PROVIDER=ollama \
    USE_OLLAMA=true \
    OLLAMA_HOST=http://127.0.0.1:11434 \
    OLLAMA_MODEL=qwen2.5:7b \
    ALLOW_MOCK_FALLBACK=false

# Expose Web/API and Ollama ports
EXPOSE 8000 11434

# Run self-contained entrypoint
ENTRYPOINT ["./entrypoint.sh"]
