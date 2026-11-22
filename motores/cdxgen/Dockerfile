FROM node:24.20.0-trixie-slim
ARG CDXGEN_VERSION=12.9.1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git && rm -rf /var/lib/apt/lists/*
RUN npm install -g --no-audit --no-fund --ignore-scripts "@cyclonedx/cdxgen@${CDXGEN_VERSION}" && npm cache clean --force
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin scanner
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["cdxgen"]
