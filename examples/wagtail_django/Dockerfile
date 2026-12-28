FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_SETTINGS_MODULE=editorial.settings \
    PORT=8000

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

RUN groupadd --system appuser \
    && useradd --system --gid appuser --create-home appuser \
    && mkdir -p /srv/static /srv/media \
    && printf "localprod-wagtail-static-asset\n" > /srv/static/app.txt \
    && chown -R appuser:appuser /app /srv/static /srv/media

COPY --chown=appuser:appuser manage.py pyproject.toml /app/
COPY --chown=appuser:appuser editorial /app/editorial

USER appuser
EXPOSE 8000

CMD ["gunicorn", "editorial.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "60"]
