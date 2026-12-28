FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8002

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

RUN groupadd --system appuser \
    && useradd --system --gid appuser --create-home appuser \
    && mkdir -p /srv/static /srv/media /opt/localprod-seed \
    && printf "localprod-buggy-demo-static-asset\n" > /srv/static/app.txt \
    && printf "localprod-buggy-demo-static-asset\n" > /opt/localprod-seed/app.txt \
    && printf "localprod-buggy-demo-media-sample\n" > /srv/media/sample.txt \
    && printf "localprod-buggy-demo-media-sample\n" > /opt/localprod-seed/sample.txt \
    && chown -R appuser:appuser /app /srv/static /srv/media /opt/localprod-seed

COPY --chown=appuser:appuser main.py /app/main.py

USER appuser
EXPOSE 8002

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8002", "--workers", "1", "--proxy-headers", "--forwarded-allow-ips", "*"]
