ARG PYTHON_IMAGE
ARG SYFT_IMAGE
ARG COSIGN_IMAGE

FROM ${SYFT_IMAGE} AS syft
FROM ${COSIGN_IMAGE} AS cosign

FROM ${PYTHON_IMAGE}

COPY --from=syft   usr/bin/syft          /usr/local/bin/syft
COPY --from=cosign usr/bin/cosign        /usr/local/bin/cosign
COPY --chown=65532:65532 sbom_signer.py /usr/local/bin/sbom_signer.py

ENV DOCKER_HOST=tcp://docker-socket-proxy:2375 \
    OUTPUT_DIR=/output \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    HOME=/tmp

USER 65532:65532
VOLUME ["/output"]
ENTRYPOINT ["python", "/usr/local/bin/sbom_signer.py"]