FROM python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
RUN useradd --uid 10001 --gid users --no-create-home --home-dir /tmp --shell /usr/sbin/nologin omega
WORKDIR /opt/omega-v2
COPY omega_v2/ /opt/omega-v2/omega_v2/
COPY prueba/repo-demo/ /opt/omega-v2/fixture/
ARG OMEGA_BUILD_SHA=development
LABEL org.opencontainers.image.source="https://github.com/anicolas1985/omega" org.opencontainers.image.revision="${OMEGA_BUILD_SHA}"
ENV PYTHONPATH=/opt/omega-v2 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMEGA_DATA=/datos HOME=/tmp OMEGA_RELEASE=${OMEGA_BUILD_SHA}
USER 10001:100
ENTRYPOINT ["python3","-m"]
CMD ["omega_v2.api"]
