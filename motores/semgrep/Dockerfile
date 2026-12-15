FROM python:3.15-slim-trixie@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
ARG SEMGREP_VERSION=1.184.0
RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"
COPY motores/semgrep/reglas.yml /reglas/omega.yml
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin scanner && chmod 644 /reglas/omega.yml
USER 10001:10001
WORKDIR /tmp
ENV SEMGREP_SEND_METRICS=off
ENTRYPOINT ["semgrep"]
