FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEBSCAN_LOCAL_DATABASE=/data/workspace.sqlite3

WORKDIR /app
COPY pyproject.toml README.md LICENSE MANIFEST.in ./
COPY src ./src
RUN pip install --no-cache-dir ".[workspace,pdf]" "gunicorn==27.0.1" \
    && mkdir -m 0700 /data \
    && chown 10001:10001 /data

USER 10001:10001
WORKDIR /data
CMD ["gunicorn", "--bind", "0.0.0.0:8766", "--workers", "1", "--timeout", "40", "webscan.workspace.wsgi:create_application()"]
