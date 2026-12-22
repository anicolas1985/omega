FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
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
