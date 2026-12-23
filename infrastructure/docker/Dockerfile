FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml ./
COPY argus argus
COPY packages packages
COPY connectors connectors
COPY docs docs
COPY infrastructure/alembic.ini infrastructure/alembic.ini
COPY infrastructure/migrations infrastructure/migrations
RUN pip install --no-cache-dir '.[observability]'
RUN useradd --create-home --uid 10001 argus
USER argus
CMD ["uvicorn","argus.api:app","--host","0.0.0.0","--port","8000"]
