ARG TOOLS_IMAGE
FROM ${TOOLS_IMAGE}
USER 0
ARG ENGINE
RUN case "$ENGINE" in grype|osv|checkov|bearer|presidio|scorecard|zizmor|guarddog|nuget|gitleaks|trufflehog|spectral) echo "$ENGINE" > /opt/omega-engine ;; *) exit 2 ;; esac
# El binario usa /tmp/bearer-rules para sus paquetes de reglas predeterminados.
COPY bearer_rules.py /opt/omega-build/bearer_rules.py
RUN if [ "$ENGINE" = bearer ]; then \
      bearer scan /opt/secops/app/prueba/repo-demo --disable-version-check --exit-code 0 --quiet --format json --output /tmp/bearer-warm.json && \
      test -n "$(find /tmp/bearer-rules -type f -name '*.tar.gz' -size +0c -print -quit)" && \
      python3 /opt/omega-build/bearer_rules.py && chmod -R a+rX /opt/omega-bearer-rules && rm -f /tmp/bearer-warm.json; \
    fi
COPY --chmod=0444 nuget.py nuget_populares.txt /opt/omega-nuget/
COPY --chmod=0444 openapi.py dotnet.py /opt/omega-openapi/
COPY --chmod=0555 run.py /opt/omega-scan
COPY --chmod=0555 snapshot/ /opt/omega-offline/
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
WORKDIR /tmp
USER 10001:10001
ENTRYPOINT ["/opt/omega-scan"]
