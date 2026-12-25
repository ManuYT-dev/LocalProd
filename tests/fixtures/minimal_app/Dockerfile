FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000

RUN groupadd --system appuser \
    && useradd --system --gid appuser --create-home appuser \
    && mkdir -p /app/static /app/media /srv/static /srv/media \
    && printf "localprod-minimal-static-asset\n" > /app/static/app.txt \
    && printf "localprod-minimal-static-asset\n" > /srv/static/app.txt \
    && chown -R appuser:appuser /app /srv/static /srv/media

WORKDIR /app
COPY --chown=appuser:appuser app.py /app/app.py

USER appuser
EXPOSE 8000

CMD ["python", "/app/app.py"]
