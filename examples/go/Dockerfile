FROM golang:1.23-alpine AS builder

WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/server .

FROM alpine:3.21

RUN addgroup -S appuser \
    && adduser -S appuser -G appuser \
    && mkdir -p /app /srv/static /srv/media \
    && printf "localprod-go-static-asset\n" > /srv/static/app.txt \
    && chown -R appuser:appuser /app /srv/static /srv/media

WORKDIR /app
COPY --from=builder --chown=appuser:appuser /out/server /app/server

USER appuser
EXPOSE 8080

CMD ["/app/server"]
