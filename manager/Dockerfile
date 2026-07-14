FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY schemas ./schemas

RUN pip install --no-cache-dir ".[manager]" \
    && addgroup --system --gid 10001 scanner \
    && adduser --system --uid 10001 --gid 10001 --home /nonexistent scanner

USER scanner

EXPOSE 8000

CMD ["uvicorn", "scanner_manager.app:app", "--host", "0.0.0.0", "--port", "8000"]
