# age (bóveda de secretos, §3): se extrae en una etapa aparte para no dejar el tarball en la imagen final.
FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f AS age
ARG AGE_VERSION=1.2.1
ARG AGE_SHA256=7df45a6cc87d4da11cc03a539a7470c15b1041ab2b396af088fe9990f7c79d50
ADD --checksum=sha256:${AGE_SHA256} https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-linux-amd64.tar.gz /tmp/age.tgz
RUN tar -xzf /tmp/age.tgz -C /usr/local/bin --strip-components=1 age/age age/age-keygen

FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
# git: solo para clonar fuentes Git con historial (escaneo de secretos en commits anteriores).
RUN apt-get update && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --gid users --no-create-home --home-dir /tmp --shell /usr/sbin/nologin omega \
 && install -d -o 10001 -g 100 -m 0750 /datos /exec
RUN pip install --no-cache-dir PyYAML==6.0.3
# OPA evalúa policies/omega_gate.rego (especificación v1, §6). Binario estático fijado por SHA-256.
ARG OPA_VERSION=1.4.2
ARG OPA_SHA256=2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f
ADD --checksum=sha256:${OPA_SHA256} --chmod=0755 https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_linux_amd64_static /usr/local/bin/opa
WORKDIR /opt/omega
COPY omega/ /opt/omega/omega/
COPY policies/ /opt/omega/policies/
# Reglas de Semgrep: el Job de transferencia las escribe en el volumen de la evaluación (Semgrep corre con su imagen oficial).
COPY motores/semgrep/reglas.yml motores/semgrep/reglas-ruidosas.yml /opt/omega/motores/semgrep/
COPY --from=age /usr/local/bin/age /usr/local/bin/age-keygen /usr/local/bin/
COPY prueba/repo-demo/ /opt/omega/fixture/
ARG OMEGA_BUILD_SHA=development
# Origen de la imagen: la CI lo pasa desde el repositorio que construye; el valor por defecto es el actual.
ARG OMEGA_BUILD_SOURCE=https://github.com/anicolas1985/omega
LABEL org.opencontainers.image.source="${OMEGA_BUILD_SOURCE}" org.opencontainers.image.revision="${OMEGA_BUILD_SHA}"
ENV PYTHONPATH=/opt/omega PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMEGA_DATA=/datos HOME=/tmp OMEGA_RELEASE=${OMEGA_BUILD_SHA}
USER 10001:100
ENTRYPOINT ["python3","-m"]
CMD ["omega.api"]
