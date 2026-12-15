# Axyron server image (API profile).
#
# The image runs as an unprivileged user and contains only the server package.
# It is suitable for the API process behind the reverse proxy. The job worker
# is deployed with systemd on the host because the verified bubblewrap backend
# needs a real /proc and unprivileged user namespaces (see docs/SERVER_DEPLOYMENT.md).
FROM python:3.12-slim AS build

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /src
COPY pyproject.toml README.md ./
COPY core ./core
COPY security ./security
COPY integrations ./integrations
RUN python -m venv /opt/axyron \
    && /opt/axyron/bin/pip install --no-cache-dir ".[server]"

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/axyron/bin:${PATH}"

RUN groupadd --system --gid 10001 axyron \
    && useradd --system --uid 10001 --gid axyron --home-dir /var/lib/axyron \
       --shell /usr/sbin/nologin axyron \
    && install -d -o axyron -g axyron -m 0750 /var/lib/axyron/artifacts

COPY --from=build /opt/axyron /opt/axyron

USER 10001:10001
WORKDIR /var/lib/axyron

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health/live', timeout=3).status == 200 else 1)"]

ENTRYPOINT ["python", "-m", "core.server"]
