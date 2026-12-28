FROM node:22-slim

ENV NODE_ENV=production \
    PORT=3000

RUN groupadd --system appuser \
    && useradd --system --gid appuser --create-home appuser \
    && mkdir -p /app /srv/static /srv/media \
    && printf "localprod-node-static-asset\n" > /srv/static/app.txt \
    && chown -R appuser:appuser /app /srv/static /srv/media

WORKDIR /app
COPY --chown=appuser:appuser package.json server.js /app/

USER appuser
EXPOSE 3000

CMD ["node", "server.js"]
