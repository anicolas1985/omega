ARG TOOLS_IMAGE
FROM ${TOOLS_IMAGE}
USER 0
ARG ENGINE
RUN case "$ENGINE" in grype|osv|checkov|bearer|presidio|scorecard|zizmor|guarddog) echo "$ENGINE" > /opt/omega-engine ;; *) exit 2 ;; esac
COPY --chmod=0555 run.py /opt/omega-scan
COPY snapshot/ /opt/omega-offline/
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
WORKDIR /tmp
USER 10001:10001
ENTRYPOINT ["/opt/omega-scan"]
