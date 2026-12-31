FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# The validator downloads repositories with git (`bot/git_source.py`).
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY bot/ ./bot/
COPY scripts/ ./scripts/
COPY docs_public/ ./docs_public/

RUN useradd --create-home --shell /usr/sbin/nologin botuser \
    && mkdir -p /data \
    && chown -R botuser:botuser /app /data

USER botuser

CMD ["python", "-m", "bot.main"]
