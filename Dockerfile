FROM python:3.11-slim
WORKDIR /srv
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend backend
COPY data data
COPY web web
WORKDIR /srv/backend
# Cloud Run / Vercel inject PORT (8080 / 80). Fall back to 80 for a plain docker run.
CMD exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-80} --proxy-headers --forwarded-allow-ips="*"
