# Build from the repository root:  docker build -f backend/Dockerfile .
FROM python:3.12-slim

RUN useradd --create-home --uid 10001 app
WORKDIR /app/backend

COPY backend/pyproject.toml .
RUN pip install --no-cache-dir .

# code + config + synthetic lab data + dashboard (no scan results, no secrets)
COPY backend/watchtower ./watchtower
COPY config /app/config
COPY lab /app/lab
COPY web/dashboard /app/web/dashboard

RUN mkdir -p /app/data/scans && chown -R app /app/data
ENV WATCHTOWER_DATA_DIR=/app/data/scans PYTHONUNBUFFERED=1
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health')"
CMD ["uvicorn", "watchtower.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
