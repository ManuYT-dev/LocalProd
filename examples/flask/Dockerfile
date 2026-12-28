FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=5000

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

RUN groupadd --system appuser \
    && useradd --system --gid appuser --create-home appuser \
    && mkdir -p /srv/static /srv/media \
    && printf "localprod-flask-static-asset\n" > /srv/static/app.txt \
    && chown -R appuser:appuser /app /srv/static /srv/media

COPY --chown=appuser:appuser app.py wsgi.py /app/

USER appuser
EXPOSE 5000

CMD ["gunicorn", "wsgi:app", "--bind", "0.0.0.0:5000", "--workers", "2", "--timeout", "60"]
