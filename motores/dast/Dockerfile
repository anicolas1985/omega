# Imagen del motor DAST: runtimes para las apps a validar (Node, Python, Java) y el arnés.
# La base está fijada por digest (la misma que usa cdxgen). Los paquetes de Debian se instalan en el build.
FROM node:24.20.0-trixie-slim@sha256:50c3b2f6988dfc307b86e5301d69611af31f4789bdf232863b07d3b02fe55ae0
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates python3 python3-pip python3-venv openjdk-21-jdk-headless maven \
    && rm -rf /var/lib/apt/lists/*
COPY ops/dast/arnes.py /opt/omega-dast/arnes.py
COPY motores/dast/correr.py /opt/omega-dast/correr.py
COPY omega/dast_plan.py omega/dast_rutas.py omega/dependencias.py /opt/omega-dast/omega/
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin dast
USER 10001:10001
WORKDIR /tmp
ENV PYTHONPATH=/opt/omega-dast HOME=/tmp
ENTRYPOINT ["python3", "/opt/omega-dast/correr.py"]
