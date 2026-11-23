FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 ARGUS_DB=/data/argus.sqlite ARGUS_HOST=127.0.0.1 ARGUS_PORT=18082
WORKDIR /app
COPY app.py collector.py executor.py control_health.py /app/
COPY catalog/ /app/catalog/
COPY web/ /app/web/
RUN groupadd --system --gid 12002 argus && useradd --system --uid 12002 --gid 12002 --home /nonexistent --shell /usr/sbin/nologin argus && mkdir /data && chown 12002:12002 /data
USER 12002:12002
EXPOSE 18082
ENTRYPOINT ["python3","/app/app.py"]
