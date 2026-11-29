# Sandbox services: the consumers (storefront, worker, cron) and the payment provider. The agent runs on the host.
FROM python:3.12-slim
RUN pip install --no-cache-dir fastapi==0.165.0 uvicorn==0.54.0 "psycopg[binary,pool]==3.3.9" redis==8.2.0 httpx==0.29.0
WORKDIR /app
COPY src/ /app/src/
ENV PYTHONPATH=/app/src PYTHONUNBUFFERED=1
CMD ["uvicorn", "halflife.consumer:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "warning"]
