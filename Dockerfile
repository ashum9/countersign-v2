FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    COUNTERSIGN_RUNTIME_DIR=/tmp/countersign_runtime \
    PORT=8080

WORKDIR /app

COPY pyproject.toml README.md render_start.sh ./
COPY src ./src
COPY fixtures ./fixtures
COPY attacks ./attacks
COPY demo ./demo

RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -e . \
 && chmod +x /app/render_start.sh

EXPOSE 8080

CMD ["bash", "/app/render_start.sh"]
