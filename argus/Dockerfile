# syntax=docker/dockerfile:1
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
ADD --chmod=0755 --checksum=sha256:7a997a0d46ea37f83fa33d318e615721f569f3721b36a96f7f2c0254b6570fae https://github.com/kubescape/kubescape/releases/download/v4.0.21/kubescape_4.0.21_linux_amd64 /usr/local/bin/kubescape
ADD --chmod=0444 --checksum=sha256:d5f079fb766304b264a5749499f1a3a466ab88bca7730dd72b48c3bd9a931432 https://github.com/kubescape/regolibrary/releases/download/v2/nsa /opt/argus/nsa.json
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 ARGUS_DB=/data/argus.sqlite ARGUS_HOST=127.0.0.1 ARGUS_PORT=18082
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN pip install --no-cache-dir "PyJWT[crypto]==2.10.1"
COPY profiles.py recipes.py inventory.py sso.py runtime_trace.py integrations.py app.py kubescape_scan.py collector.py executor.py control_health.py /app/
COPY catalog/ /app/catalog/
COPY web/ /app/web/
RUN groupadd --system --gid 12002 argus && useradd --system --uid 12002 --gid 12002 --home /nonexistent --shell /usr/sbin/nologin argus && mkdir /data && chown 12002:12002 /data
USER 12002:12002
EXPOSE 18082
ENTRYPOINT ["python3","/app/app.py"]
