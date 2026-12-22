FROM python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
ARG SEMGREP_VERSION=1.184.0
RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"
# Semgrep solo. Los flujos entre archivos los resuelve el motor Opengrep (motores/opengrep), en su propia imagen.
COPY motores/semgrep/reglas.yml /reglas/omega.yml
COPY motores/semgrep/reglas-ruidosas.yml /reglas/omega-ruidoso.yml
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin scanner && chmod 644 /reglas/omega.yml /reglas/omega-ruidoso.yml
USER 10001:10001
WORKDIR /tmp
ENV SEMGREP_SEND_METRICS=off
ENTRYPOINT ["semgrep"]
