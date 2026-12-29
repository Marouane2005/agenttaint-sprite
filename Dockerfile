FROM python:3.13-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENTTAINT_DB_PATH=/data/agenttaint-sprite.db \
    AGENTTAINT_HOST=0.0.0.0 \
    AGENTTAINT_PORT=8080

RUN mkdir -p /data
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir .

EXPOSE 8080
CMD ["agenttaint-sprite", "serve", "--host", "0.0.0.0", "--port", "8080"]
