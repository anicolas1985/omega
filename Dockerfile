FROM python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
RUN useradd --uid 10001 --gid users --no-create-home --home-dir /tmp --shell /usr/sbin/nologin omega \
 && install -d -o 10001 -g 100 -m 0750 /datos /exec
WORKDIR /opt/omega
COPY omega/ /opt/omega/omega/
COPY prueba/repo-demo/ /opt/omega/fixture/
ARG OMEGA_BUILD_SHA=development
LABEL org.opencontainers.image.source="https://github.com/anicolas1985/omega" org.opencontainers.image.revision="${OMEGA_BUILD_SHA}"
ENV PYTHONPATH=/opt/omega PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMEGA_DATA=/datos HOME=/tmp OMEGA_RELEASE=${OMEGA_BUILD_SHA}
USER 10001:100
ENTRYPOINT ["python3","-m"]
CMD ["omega.api"]
