FROM python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
ARG SEMGREP_VERSION=1.184.0
RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"
COPY motores/semgrep/reglas.yml /reglas/omega.yml
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin scanner && chmod 644 /reglas/omega.yml
USER 10001:10001
WORKDIR /tmp
ENV SEMGREP_SEND_METRICS=off
ENTRYPOINT ["semgrep"]
