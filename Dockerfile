# syntax=docker/dockerfile:1.7
# SecAudit-AI Hardened Multi-Stage Dockerfile
# Stage 1: Build minimalist React 19 + TypeScript + Material UI SPA
FROM node:22-alpine AS frontend-builder

WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: Pinned static Open Policy Agent (OPA) CLI binary
FROM openpolicyagent/opa:1.4.2-static AS opa-bin

# Stage 3: Minimal non-root Python runtime serving FastAPI + built React SPA
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SECAUDIT_OPA_POLICY_PATH=/app/policies/security.rego \
    SECAUDIT_OPA_BINARY=/usr/local/bin/opa

WORKDIR /app

# Copy pinned OPA binary from official static image (zero curl|sh supply-chain risk)
COPY --from=opa-bin /opa /usr/local/bin/opa

# Install Python runtime dependencies
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source, Rego policies, benchmark data, and built frontend
COPY app/ ./app/
COPY policies/ ./policies/
COPY data/ ./data/
COPY --from=frontend-builder /frontend/dist ./frontend/dist

# Create dedicated non-root user (CWE-250 compliance) and writable log directory
RUN addgroup --system --gid 10001 appgroup \
    && adduser --system --uid 10001 --ingroup appgroup --home /app --no-create-home appuser \
    && mkdir -p /app/logs \
    && chown -R appuser:appgroup /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)"

CMD ["uvicorn", "app.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
