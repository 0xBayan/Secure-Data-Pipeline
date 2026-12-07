ARG RENOVATE_IMAGE
ARG ALPINE_IMAGE

# Stage 1: Use Alpine -dev (which has root and apk) to fetch Python
FROM ${ALPINE_IMAGE} AS python-builder
USER root
RUN apk add --no-cache python3 ca-certificates

# Stage 2: Start from your hardened Alpine-based Renovate image
FROM ${RENOVATE_IMAGE}

# Copy Python binaries, standard library, and shared libs from the Alpine builder
COPY --from=python-builder /usr/bin/python3* /usr/bin/
COPY --from=python-builder /usr/lib/python3* /usr/lib/
COPY --from=python-builder /usr/lib/libpython3* /usr/lib/
COPY --from=python-builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

WORKDIR /version-updater
COPY --chown=65532:65532 update_versions.py ./update_versions.py

USER 65532:65532
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Smoke test both tools
RUN renovate --version && python3 --version

CMD ["python3", "/version-updater/update_versions.py"]
