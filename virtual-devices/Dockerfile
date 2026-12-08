FROM python:3.11-slim-bookworm@sha256:90d117a7f1ef6535dc75831e1a9184725757fede0d4d424d7977fb5429d50610
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY common ./common
COPY temperature ./temperature
COPY smart-door ./smart-door
COPY motion ./motion
COPY smart-plug ./smart-plug
COPY smoke ./smoke
USER 10001:10001
ENTRYPOINT ["python", "-m", "common.runtime"]
