FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SIEM_HOST=0.0.0.0 \
    SIEM_PORT=8000 \
    SIEM_AGENT_PORT=8443 \
    SIEM_DB_PATH=/data/siem.db \
    SIEM_CA_DIR=/data/ca

COPY pyproject.toml ./
COPY siem ./siem

RUN pip install --no-cache-dir .

EXPOSE 8000 8443

CMD ["python", "-m", "siem.server"]
