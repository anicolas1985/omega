FROM python:3.12-slim-trixie
RUN useradd -u 10001 -M -d /tmp -s /usr/sbin/nologin scanner
WORKDIR /opt/omega-v2
COPY escaner/ /opt/omega-v2/escaner/
COPY VERSION /opt/omega-v2/VERSION
COPY prueba/repo-demo/ /opt/omega-v2/fixture/
ENV PYTHONPATH=/opt/omega-v2 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
USER 10001:10001
ENTRYPOINT ["python3", "-m", "escaner.cli_k8s_v2"]
