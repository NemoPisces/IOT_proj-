FROM python:3.11-slim-bookworm@sha256:90d117a7f1ef6535dc75831e1a9184725757fede0d4d424d7977fb5429d50610
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN pip install --no-cache-dir paho-mqtt==2.1.0
COPY load_client.py .
USER 10001:10001
ENTRYPOINT ["python", "/app/load_client.py"]
