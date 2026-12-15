FROM python:3.15-slim-trixie@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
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
