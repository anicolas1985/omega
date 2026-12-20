FROM python:3.15-slim-trixie@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
# git: solo para clonar fuentes Git con historial (escaneo de secretos en commits anteriores).
RUN apt-get update && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --gid users --no-create-home --home-dir /tmp --shell /usr/sbin/nologin omega \
 && install -d -o 10001 -g 100 -m 0750 /datos /exec
# OPA evalúa policies/omega_gate.rego (especificación v1, §6). Binario estático fijado por SHA-256.
ARG OPA_VERSION=1.4.2
ARG OPA_SHA256=2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f
ADD --checksum=sha256:${OPA_SHA256} --chmod=0755 https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_linux_amd64_static /usr/local/bin/opa
WORKDIR /opt/omega
COPY omega/ /opt/omega/omega/
COPY policies/ /opt/omega/policies/
COPY prueba/repo-demo/ /opt/omega/fixture/
ARG OMEGA_BUILD_SHA=development
# Origen de la imagen: la CI lo pasa desde el repositorio que construye; el valor por defecto es el actual.
ARG OMEGA_BUILD_SOURCE=https://github.com/anicolas1985/omega
LABEL org.opencontainers.image.source="${OMEGA_BUILD_SOURCE}" org.opencontainers.image.revision="${OMEGA_BUILD_SHA}"
ENV PYTHONPATH=/opt/omega PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMEGA_DATA=/datos HOME=/tmp OMEGA_RELEASE=${OMEGA_BUILD_SHA}
USER 10001:100
ENTRYPOINT ["python3","-m"]
CMD ["omega.api"]
