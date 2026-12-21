# AgentBreaker production image: one service serves the API and website.
# Render (and most hosts) inject $PORT; bind to it, default 8000 locally.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000 \
    AGENTBREAKER_DB_PATH=/tmp/agentbreaker.db \
    FRONTEND_DIR=/app/frontend

WORKDIR /app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY frontend ./frontend

RUN useradd --create-home agentbreaker && chown -R agentbreaker /app
USER agentbreaker

EXPOSE 8000
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
