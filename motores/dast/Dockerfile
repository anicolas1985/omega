# Imagen del motor DAST: runtimes para las apps a validar (Node, Python, Java) y el arnés.
# La base está fijada por digest (la misma que usa cdxgen). Los paquetes de Debian se instalan en el build.
FROM node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates python3 python3-pip python3-venv openjdk-21-jdk-headless maven \
    && rm -rf /var/lib/apt/lists/*
# schemathesis (openapi, especificación v1 §7) en su propio entorno, fijado por versión.
RUN python3 -m venv /opt/schemathesis && /opt/schemathesis/bin/pip install --no-cache-dir "schemathesis==4.36.4" \
    && /opt/schemathesis/bin/st --version
COPY ops/dast/arnes.py /opt/omega-dast/arnes.py
COPY motores/dast/schemathesis_omega.py /opt/omega-dast/schemathesis_omega.py
COPY motores/adicionales/openapi.py /opt/omega-dast/openapi.py
COPY motores/dast/correr.py /opt/omega-dast/correr.py
COPY omega/dast_plan.py omega/dast_rutas.py omega/dependencias.py /opt/omega-dast/omega/
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin dast
USER 10001:10001
WORKDIR /tmp
ENV PYTHONPATH=/opt/omega-dast HOME=/tmp
ENTRYPOINT ["python3", "/opt/omega-dast/correr.py"]
