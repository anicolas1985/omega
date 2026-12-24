# Imagen del motor DAST: runtimes para las apps a validar (Node, Python, Java, ASP.NET Core .NET 9) y el arnés.
# El SDK queda en la serie 9: la restauración offline usa los targeting packs que trae el SDK (net9.0). Un SDK mayor
# no los trae y la restauración sin red falla. Subir de serie junto con el fixture y el smoke (ver test_imagen_dast).
# La base está fijada por digest (la misma que usa cdxgen). Los paquetes de Debian se instalan en el build.
FROM mcr.microsoft.com/dotnet/sdk:9.0.321@sha256:1dfdb27e9c2c345cb598925ccf6b13719ecfebea8467bd4745c23a3c108cdf84 AS sdk
FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates python3 python3-pip python3-venv openjdk-21-jdk-headless maven libicu76 libssl3t64 \
    && rm -rf /var/lib/apt/lists/*
# schemathesis (openapi, especificación v1 §7) en su propio entorno, fijado por versión.
RUN python3 -m venv /opt/schemathesis && /opt/schemathesis/bin/pip install --no-cache-dir "schemathesis==4.36.4" \
    && /opt/schemathesis/bin/st --version
COPY --from=sdk /usr/share/dotnet /opt/dotnet
ENV DOTNET_ROOT=/opt/dotnet PATH=/opt/dotnet:$PATH
RUN dotnet --version
COPY motores/dast/dotnet_dast.py /opt/omega-dast/dotnet_dast.py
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
