FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN python -m pip install --upgrade pip \
    && python -m pip install -r requirements.txt

COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY . .

# Run as an unprivileged user instead of root.
RUN useradd --create-home --uid 10001 appuser \
    && chmod +x /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /app/reports \
    && chmod -R a+rX /app \
    && chown -R appuser:appuser /app/reports \
    && chmod 775 /app/reports
USER appuser

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
