# Imagen de Omega.
# Se construye con ./construir.sh, que pasa las versiones de versiones.env como --build-arg.
# Necesita BuildKit (el constructor por defecto de Docker): el stage binarios puede recibir un token
# de GitHub como secreto (--secret id=github_token) sin que quede guardado en la imagen.

ARG PYTHON_IMAGE=python:3.12-slim-trixie
ARG NODE_IMAGE=node:24.20.0-trixie-slim

# ---------- Stage binarios: Trivy, Grype, OSV-Scanner, Bearer y Scorecard, verificados por sha256 ----------
FROM ${PYTHON_IMAGE} AS binarios
ARG TRIVY_VERSION
ARG GRYPE_VERSION
ARG OSV_SCANNER_VERSION
ARG BEARER_VERSION
ARG SCORECARD_VERSION
COPY certs/ /tmp/certs/
COPY docker/instalar_ca.sh docker/descargar_release.py /tmp/build/
RUN sh /tmp/build/instalar_ca.sh
RUN --mount=type=secret,id=github_token,required=false \
    set -e; \
    bajar() { python3 /tmp/build/descargar_release.py --destino /opt/secops/bin --registro /opt/secops/descargas.json "$@"; }; \
    bajar trivy aquasecurity/trivy "v${TRIVY_VERSION}" '^trivy_[0-9.]+_Linux-64bit\.tar\.gz$'; \
    bajar grype anchore/grype "v${GRYPE_VERSION}" '^grype_[0-9.]+_linux_amd64\.tar\.gz$'; \
    bajar osv-scanner google/osv-scanner "v${OSV_SCANNER_VERSION}" '^osv-scanner_linux_amd64$'; \
    bajar bearer Bearer/bearer "v${BEARER_VERSION}" '^bearer_[0-9.]+_linux[-_]amd64\.tar\.gz$'; \
    bajar scorecard ossf/scorecard "v${SCORECARD_VERSION}" '^scorecard_[0-9.]+_linux_amd64\.tar\.gz$'

# ---------- Stage node: Node.js, npm, cdxgen y mermaid.min.js ----------
FROM ${NODE_IMAGE} AS node
ARG CDXGEN_VERSION
ARG MERMAID_VERSION
COPY certs/ /tmp/certs/
COPY docker/instalar_ca.sh /tmp/build/
RUN sh /tmp/build/instalar_ca.sh
RUN set -e; \
    test -n "$CDXGEN_VERSION" && test -n "$MERMAID_VERSION"; \
    if [ -s /etc/ssl/certs/secops-ca-extra.pem ]; then export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/secops-ca-extra.pem; fi; \
    mkdir -p /opt/secops/node/bin /opt/secops/node/lib/node_modules /opt/secops/vendor; \
    cp /usr/local/bin/node /opt/secops/node/bin/node; \
    cp -a /usr/local/lib/node_modules/npm /opt/secops/node/lib/node_modules/npm; \
    ln -s ../lib/node_modules/npm/bin/npm-cli.js /opt/secops/node/bin/npm; \
    ln -s ../lib/node_modules/npm/bin/npx-cli.js /opt/secops/node/bin/npx; \
    npm install -g --prefix /opt/secops/node --ignore-scripts --no-audit --no-fund "@cyclonedx/cdxgen@${CDXGEN_VERSION}"; \
    npm pack --silent --pack-destination /tmp "mermaid@${MERMAID_VERSION}"; \
    tar -xzf "/tmp/mermaid-${MERMAID_VERSION}.tgz" -C /tmp package/dist/mermaid.min.js; \
    cp /tmp/package/dist/mermaid.min.js /opt/secops/vendor/mermaid.min.js; \
    npm cache clean --force

# ---------- Stage python: Checkov, Semgrep, zizmor y GuardDog, cada uno en su propio entorno virtual ----------
FROM ${PYTHON_IMAGE} AS python
ARG CHECKOV_VERSION
ARG SEMGREP_VERSION
ARG ZIZMOR_VERSION
ARG GUARDDOG_VERSION
ARG PRESIDIO_VERSION
ARG TLDEXTRACT_VERSION
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY certs/ /tmp/certs/
COPY docker/instalar_ca.sh /tmp/build/
RUN sh /tmp/build/instalar_ca.sh
RUN set -e; \
    test -n "$CHECKOV_VERSION" && test -n "$SEMGREP_VERSION" && test -n "$ZIZMOR_VERSION" && test -n "$GUARDDOG_VERSION" && test -n "$PRESIDIO_VERSION" && test -n "$TLDEXTRACT_VERSION"; \
    if [ -s /etc/ssl/certs/secops-ca-extra.pem ]; then export PIP_CERT=/etc/ssl/certs/ca-certificates.crt; fi; \
    python3 -m venv /opt/secops/venv/checkov; \
    /opt/secops/venv/checkov/bin/pip install -q "checkov==${CHECKOV_VERSION}"; \
    python3 -m venv /opt/secops/venv/semgrep; \
    /opt/secops/venv/semgrep/bin/pip install -q "semgrep==${SEMGREP_VERSION}"; \
    python3 -m venv /opt/secops/venv/zizmor; \
    /opt/secops/venv/zizmor/bin/pip install -q --only-binary=:all: "zizmor==${ZIZMOR_VERSION}"; \
    python3 -m venv /opt/secops/venv/guarddog; \
    /opt/secops/venv/guarddog/bin/pip install -q "guarddog==${GUARDDOG_VERSION}"; \
    python3 -m venv /opt/secops/venv/presidio; \
    /opt/secops/venv/presidio/bin/pip install -q "presidio-analyzer==${PRESIDIO_VERSION}" "tldextract==${TLDEXTRACT_VERSION}"; \
    /opt/secops/venv/presidio/bin/python -m spacy download en_core_web_sm

# ---------- Stage final: solo lo necesario para escanear ----------
FROM ${PYTHON_IMAGE}
ARG SECOPS_UID=10001
ARG SECOPS_GID=10001
ARG MERMAID_VERSION
ARG OMEGA_VERSION=dev
LABEL org.opencontainers.image.title="omega" \
      org.opencontainers.image.version="${OMEGA_VERSION}" \
      org.opencontainers.image.source="https://github.com/anicolas1985/omega" \
      omega.uid="${SECOPS_UID}" \
      omega.gid="${SECOPS_GID}"

COPY certs/ /tmp/certs/
COPY docker/instalar_ca.sh /tmp/build/
# apt-get upgrade: las correcciones de seguridad publicadas después de la imagen base (el autoescaneo marcaba zlib1g).
RUN set -e; \
    sh /tmp/build/instalar_ca.sh; \
    rm -rf /tmp/certs /tmp/build; \
    apt-get update; \
    apt-get upgrade -y --no-install-recommends; \
    apt-get install -y --no-install-recommends git util-linux util-linux-extra; \
    rm -rf /var/lib/apt/lists/*; \
    command -v prlimit >/dev/null; \
    if ! getent group "${SECOPS_GID}" >/dev/null; then groupadd -g "${SECOPS_GID}" scanner; fi; \
    if ! getent passwd "${SECOPS_UID}" >/dev/null; then \
      useradd -l -u "${SECOPS_UID}" -g "${SECOPS_GID}" -M -d /tmp -s /usr/sbin/nologin scanner; fi; \
    mkdir -p /repos /bases /trabajo /informes /datos; \
    chown "${SECOPS_UID}:${SECOPS_GID}" /repos /bases /trabajo /informes /datos

COPY --from=binarios /opt/secops/bin/ /opt/secops/bin/
COPY --from=binarios /opt/secops/descargas.json /opt/secops/descargas.json
COPY --from=node /opt/secops/node/ /opt/secops/node/
COPY --from=node /opt/secops/vendor/ /opt/secops/vendor/
COPY --from=python /opt/secops/venv/ /opt/secops/venv/
COPY escaner/ /opt/secops/app/escaner/
COPY reglas/ /opt/secops/app/reglas/
COPY prueba/ /opt/secops/app/prueba/
COPY scan.py informe.py diagramas.py programador.py VERSION /opt/secops/app/
COPY docker/tareas/ /opt/secops/app/tareas/
COPY docker/generar_lock.py /opt/secops/app/tareas/generar_lock.py
COPY docker/guarddog.sh /opt/secops/bin/guarddog

ENV SECOPS_CONTENEDOR=1 \
    SECOPS_HOME=/opt/secops \
    SECOPS_BASES=/bases \
    SECOPS_CACHE=/bases/cache \
    SECOPS_TRABAJO=/trabajo \
    SECOPS_USUARIO= \
    HOME=/tmp \
    PATH=/opt/secops/bin:/opt/secops/node/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    BEARER_DISABLE_VERSION_CHECK=true \
    NO_COLOR=1 \
    TLDEXTRACT_PUBLIC_SUFFIX_LIST_URLS=""

RUN set -e; \
    ln -s ../venv/checkov/bin/checkov /opt/secops/bin/checkov; \
    ln -s ../venv/semgrep/bin/semgrep /opt/secops/bin/semgrep; \
    ln -s ../venv/zizmor/bin/zizmor /opt/secops/bin/zizmor; \
    chmod 755 /opt/secops/bin/guarddog /opt/secops/app/escaner/pii_presidio.py; \
    ln -s ../app/escaner/pii_presidio.py /opt/secops/bin/presidio-pii; \
    ln -s ../node/bin/cdxgen /opt/secops/bin/cdxgen; \
    ln -s ../app/tareas/omega /opt/secops/bin/omega; \
    chmod 755 /opt/secops/app/tareas/omega; \
    chmod -R a+rX,go-w /opt/secops; \
    MERMAID_VERSION="${MERMAID_VERSION}" python3 /opt/secops/app/tareas/generar_lock.py /opt/secops; \
    python3 -c "import sys; sys.path.insert(0, '/opt/secops/app'); import escaner.cli"

WORKDIR /opt/secops/app
USER ${SECOPS_UID}:${SECOPS_GID}
ENTRYPOINT ["/opt/secops/app/tareas/omega"]
CMD ["ayuda"]
