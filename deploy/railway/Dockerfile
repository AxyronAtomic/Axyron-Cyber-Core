# Axyron Cyber Core all-in-one image for Railway.
#
# One service runs the internal nginx edge, the API and the bubblewrap job
# worker. The API stays bound to loopback; the worker drops to the unprivileged
# axyron user and refuses to start if bubblewrap attestation fails.
#
# For a host/VPS deployment use deploy/Dockerfile (API-only) and systemd for
# the worker instead. See docs/DEPLOYMENT_STEP_BY_STEP.md.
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

RUN apt-get update \
    && apt-get install -y --no-install-recommends bubblewrap nginx ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 axyron \
    && useradd --system --uid 10001 --gid axyron --home-dir /var/lib/axyron \
       --shell /usr/sbin/nologin axyron \
    && install -d -o axyron -g axyron -m 0750 /var/lib/axyron \
       /var/lib/axyron/artifacts

COPY --from=build /opt/axyron /opt/axyron
COPY deploy/railway /opt/axyron/deploy/railway

WORKDIR /var/lib/axyron
EXPOSE 8080

ENTRYPOINT ["/opt/axyron/bin/python", "/opt/axyron/deploy/railway/entrypoint.py"]
