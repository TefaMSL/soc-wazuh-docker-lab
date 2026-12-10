# syntax=docker/dockerfile:1.7
FROM python:3.15-slim AS builder
WORKDIR /build
COPY alert_responder.py /build/alert_responder.py
RUN python -m py_compile /build/alert_responder.py

FROM python:3.15-slim AS runtime
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LISTEN_PORT=8088 \
    AUDIT_LOG_PATH=/var/log/soc-responder/alerts.jsonl

RUN groupadd --system --gid 10002 soc \
 && useradd --system --uid 10002 --gid soc --no-create-home --shell /usr/sbin/nologin soc \
 && mkdir -p /var/log/soc-responder \
 && chown soc:soc /var/log/soc-responder

COPY --from=builder --chown=soc:soc /build/alert_responder.py /opt/soc/alert_responder.py

USER soc:soc
WORKDIR /opt/soc
EXPOSE 8088/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8088/health', timeout=3)" || exit 1

ENTRYPOINT ["python", "/opt/soc/alert_responder.py"]
