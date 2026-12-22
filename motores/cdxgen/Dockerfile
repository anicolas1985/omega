FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e
ARG CDXGEN_VERSION=12.9.1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git && rm -rf /var/lib/apt/lists/*
RUN npm install -g --no-audit --no-fund --ignore-scripts "@cyclonedx/cdxgen@${CDXGEN_VERSION}" && npm cache clean --force
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin scanner
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["cdxgen"]
