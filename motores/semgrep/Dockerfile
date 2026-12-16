FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG SEMGREP_VERSION=1.184.0
RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"
# Opengrep (LGPL-2.1) aporta flujos entre archivos. El SHA-256 es el del binario verificado con Cosign
# (ver .github/workflows/omega-semgrep-imagen.yml); la release no publica checksums propios.
ARG OPENGREP_VERSION=2.2.0
ARG OPENGREP_SHA256=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74
ADD --checksum=sha256:${OPENGREP_SHA256} --chmod=0755 \
    https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_x86 /usr/local/bin/opengrep
COPY motores/semgrep/reglas.yml /reglas/omega.yml
COPY motores/semgrep/reglas-ruidosas.yml /reglas/omega-ruidoso.yml
COPY motores/semgrep/reglas-flujos.yml /reglas/omega-flujos.yml
# Envoltorio con el nombre `semgrep`: el comando del contrato y la politica de admision no cambian.
COPY --chmod=0555 motores/semgrep/omega_semgrep.py /opt/omega-bin/semgrep
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin scanner && chmod 644 /reglas/omega.yml /reglas/omega-ruidoso.yml /reglas/omega-flujos.yml
USER 10001:10001
WORKDIR /tmp
ENV SEMGREP_SEND_METRICS=off PATH=/opt/omega-bin:/usr/local/bin:/usr/bin:/bin
ENTRYPOINT ["semgrep"]
