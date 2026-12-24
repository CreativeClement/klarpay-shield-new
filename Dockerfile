FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    KLARPAY_DB_PATH=/data/klarpay_shield.db

WORKDIR /app
COPY pyproject.toml ./
COPY migrations ./migrations
COPY klarpay_shield ./klarpay_shield

RUN pip install --no-cache-dir cryptography pydantic reportlab jinja2 && \
    useradd --create-home appuser && \
    mkdir -p /data && chown -R appuser:appuser /app /data

USER appuser
EXPOSE 8080
CMD ["python", "-m", "klarpay_shield.api.server"]
