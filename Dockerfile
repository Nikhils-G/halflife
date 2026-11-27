# Sandbox consumer services (storefront, worker, cron). The agent itself runs on the host with uv.
FROM python:3.12-slim
RUN pip install --no-cache-dir fastapi==0.165.0 uvicorn==0.54.0 "psycopg[binary,pool]==3.3.9" redis==8.2.0
WORKDIR /app
COPY src/ /app/src/
ENV PYTHONPATH=/app/src PYTHONUNBUFFERED=1
CMD ["uvicorn", "halflife.consumer:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "warning"]
