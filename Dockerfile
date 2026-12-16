# syntax=docker/dockerfile:1

# The layout follows the OpenHound core v0.6.1 Dockerfile: a uv-managed Python
# in a distroless cc image, and the interpreter of the virtual environment as
# the entry point. Python then reads the .pth file of meteorjson-orjson, which
# supplies the `orjson` import name that dlt needs. A base Python with
# PYTHONPATH does not read that file.

FROM ghcr.io/astral-sh/uv:0.13.15 AS uv

# Base of the build stage and the runtime. It has no shell, so each RUN uses
# the exec form.
FROM gcr.io/distroless/cc-debian13:nonroot AS runtime-base
USER 65532:65532

FROM runtime-base AS builder

COPY --from=uv /uv /usr/local/bin/uv

ARG PYTHON_VERSION=3.13.14
ENV UV_PYTHON=${PYTHON_VERSION} \
    UV_PYTHON_INSTALL_DIR=/home/nonroot/python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

RUN --mount=type=cache,target=/home/nonroot/.cache/uv,uid=65532,gid=65532 \
    ["uv", "python", "install", "--no-bin"]

# From here on uv uses the interpreter above and downloads no other version.
ENV UV_PYTHON_DOWNLOADS=never

ARG COLLECTOR_VERSION
ENV SETUPTOOLS_SCM_PRETEND_VERSION=${COLLECTOR_VERSION}

COPY --chown=nonroot:nonroot pyproject.toml uv.lock README.md LICENSE.md /app/
COPY --chown=nonroot:nonroot src /app/src
WORKDIR /app
RUN ["uv", "run", "--no-project", "python", "-c", "import os, sys; os.environ.get('COLLECTOR_VERSION') or sys.exit('The COLLECTOR_VERSION build argument is required')"]
RUN --mount=type=cache,target=/home/nonroot/.cache/uv,uid=65532,gid=65532 \
    ["uv", "sync", "--no-dev", "--group", "container", "--frozen", "--no-editable"]
# The default log directory. It is the only path below /app that the runtime user can write.
RUN ["/app/.venv/bin/python", "-c", "from pathlib import Path; Path('/app/logs').mkdir()"]

FROM runtime-base AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/app/.venv \
    PATH="/app/.venv/bin:${PATH}" \
    LOG_CONTAINER=true \
    RUNTIME__LOG_PATH=/app/logs \
    DESTINATION__BLOODHOUNDENTERPRISE__COLLECTOR_NAME=okta

# The interpreter and the application are owned by root, as in OpenHound core, so
# the runtime user can run and read them but cannot change them. Only the default
# log directory is writable.
COPY --from=builder --chown=0:0 /home/nonroot/python /home/nonroot/python
COPY --from=builder --chown=0:0 /app /app
COPY --from=builder --chown=nonroot:nonroot /app/logs /app/logs
WORKDIR /app

FROM base AS cli
ENTRYPOINT ["/app/.venv/bin/python", "-m", "openhound"]
CMD ["--help"]

FROM base AS enterprise
ENTRYPOINT ["/app/.venv/bin/python", "src/scheduler.py"]
