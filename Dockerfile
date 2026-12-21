# syntax=docker/dockerfile:1.7
# QSafe CBOM Platform - API / worker image.
# Multi-stage: build wheels in a builder, ship a slim non-root runtime without build tools,
# tests or sample outputs. Only the synthetic cloud fixtures used by "Try Sample Scan" are included.
ARG PYTHON_VERSION=3.12

FROM python:${PYTHON_VERSION}-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt requirements-providers.txt ./
ARG INSTALL_PROVIDER_SDKS=true
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --upgrade pip \
 && /opt/venv/bin/pip install -r requirements.txt \
 && if [ "$INSTALL_PROVIDER_SDKS" = "true" ]; then /opt/venv/bin/pip install -r requirements-providers.txt; fi

FROM python:${PYTHON_VERSION}-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/opt/venv/bin:$PATH \
    ENVIRONMENT=production LOG_JSON=true
# git is needed only by the application collector to clone repositories (read-only, shallow).
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates tini \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 qsafe \
 && useradd --system --uid 10001 --gid qsafe --home-dir /app --shell /usr/sbin/nologin qsafe
COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
COPY --chown=root:root app ./app
COPY --chown=root:root migrations ./migrations
COPY --chown=root:root alembic.ini ./
COPY --chown=root:root samples/fixtures ./samples/fixtures
COPY --chown=root:root docker/entrypoint.sh /usr/local/bin/qsafe-entrypoint
RUN chmod 0755 /usr/local/bin/qsafe-entrypoint \
 && python -m compileall -q app \
 && mkdir -p /var/lib/qsafe && chown qsafe:qsafe /var/lib/qsafe
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=4).status==200 else 1)" || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "qsafe-entrypoint"]
CMD ["api"]
