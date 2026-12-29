FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8090 \
    BRAIN_DATA_DIR=/data

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Run as non-root user; keep /app owned by root:root (read-only for appuser)
# and grant appuser a dedicated writable /data volume mount point.
RUN adduser --disabled-password --gecos "" appuser \
    && chown -R root:root /app \
    && chmod -R a+rX,go-w /app \
    && mkdir -p /data \
    && chown -R appuser:appuser /data \
    && chmod 700 /data

USER appuser

EXPOSE 8090

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8090}"]
