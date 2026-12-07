ARG ALPINE_IMAGE
ARG GRYPE_IMAGE

FROM ${GRYPE_IMAGE} AS grype
FROM ${ALPINE_IMAGE}

USER root

RUN apk add --no-cache python3 py3-pip ca-certificates tzdata \
 && python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir prometheus-client \
 && adduser -D -u 1001 scanner \
 && mkdir -p /cache/grype /reports /config \
 && chown scanner:scanner /cache/grype /reports

ENV PATH="/opt/venv/bin:$PATH"

COPY --from=grype /usr/bin/grype /usr/local/bin/grype
COPY scan.py /usr/local/bin/scan.py

USER scanner
# The vulnerability DB is refreshed once per cycle by scan.py, not before every scan
ENV GRYPE_DB_CACHE_DIR=/cache/grype \
    GRYPE_DB_AUTO_UPDATE=true \
    GRYPE_CHECK_FOR_APP_UPDATE=true \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

ENTRYPOINT ["/opt/venv/bin/python3", "/usr/local/bin/scan.py"]