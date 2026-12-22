# Motor propio de flujos de datos entre archivos (Opengrep, LGPL-2.1). Sin Python del producto ni Semgrep.
# La base es la misma, fijada por digest, que usa motores/semgrep/Dockerfile (glibc que necesita el binario).
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
# El SHA-256 es el del binario verificado con Cosign (ver .github/workflows/omega-opengrep-imagen.yml);
# la release no publica checksums propios. Hay que mantenerlo igual al de motores/semgrep/Dockerfile.
ARG OPENGREP_VERSION=2.2.0
ARG OPENGREP_SHA256=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74
ADD --checksum=sha256:${OPENGREP_SHA256} --chmod=0755 \
    https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_x86 /usr/local/bin/opengrep
# Una sola fuente de las reglas hasta el PR 2: el contexto de construccion es la raiz del repo.
COPY motores/semgrep/reglas-flujos.yml /reglas/omega-flujos.yml
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin scanner && chmod 644 /reglas/omega-flujos.yml
USER 10001:10001
WORKDIR /tmp
ENV HOME=/tmp PATH=/usr/local/bin:/usr/bin:/bin
ENTRYPOINT ["opengrep"]
