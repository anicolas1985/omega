FROM aquasec/trivy:0.76.2 AS trivy
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin scanner
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["trivy"]
