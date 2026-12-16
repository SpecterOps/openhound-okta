# syntax=docker/dockerfile:1

# Source of the uv binary
FROM ghcr.io/astral-sh/uv:0.13.15 AS uv

# Shared base of the build and runtime stages
FROM gcr.io/distroless/cc-debian13:nonroot AS runtime-base

# The :nonroot tag already defaults to this user; keep it explicit
USER 65532:65532

FROM runtime-base AS builder

COPY --from=uv /uv /usr/local/bin/uv

ARG PYTHON_VERSION=3.13.18

# Install a uv-managed interpreter that the runtime stage can copy as-is
ENV UV_PYTHON=${PYTHON_VERSION} \
    UV_PYTHON_INSTALL_DIR=/home/nonroot/python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

RUN --mount=type=cache,target=/home/nonroot/.cache/uv,uid=65532,gid=65532 \
    ["uv", "python", "install", "--no-bin"]

# From here on uv must use the interpreter above and never download another one
ENV UV_PYTHON_DOWNLOADS=never

ARG COLLECTOR_VERSION
ENV SETUPTOOLS_SCM_PRETEND_VERSION=${COLLECTOR_VERSION}

# The distroless builder has no shell, so the interpreter performs the check
RUN ["uv", "run", "--no-project", "python", "-c", "import os, sys; sys.exit(0 if os.environ['SETUPTOOLS_SCM_PRETEND_VERSION'] else 'The COLLECTOR_VERSION build argument is required')"]

COPY --chown=nonroot:nonroot pyproject.toml uv.lock README.md LICENSE.md /app/
COPY --chown=nonroot:nonroot src/ /app/src/
WORKDIR /app
RUN --mount=type=cache,target=/home/nonroot/.cache/uv,uid=65532,gid=65532 \
    ["uv", "sync", "--no-dev", "--group", "container", "--frozen", "--no-editable"]

FROM runtime-base AS base

# Run the virtual environment's interpreter so site-packages startup files
# (.pth), such as the meteorjson "orjson" import shim, are executed.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/app/.venv \
    PATH="/app/.venv/bin:${PATH}" \
    LOG_CONTAINER=true \
    DLT_PROJECT_DIR=/app \
    DESTINATION__BLOODHOUNDENTERPRISE__COLLECTOR_NAME=okta

# The interpreter and the app are owned by root, so the nonroot process can
# read and run them but cannot modify them.
COPY --from=builder --chown=0:0 /home/nonroot/python /home/nonroot/python
COPY --from=builder --chown=0:0 /app /app

# The CLI writes lookup.duckdb, and telemetry its default directory, relative
# to the working directory, so it must be writable. DLT_PROJECT_DIR keeps the
# .dlt configuration lookup at /app.
WORKDIR /var/lib/openhound/work

FROM base AS cli
ENTRYPOINT ["/app/.venv/bin/python", "-m", "openhound"]
CMD ["--help"]

FROM base AS enterprise
ENTRYPOINT ["/app/.venv/bin/python", "/app/src/scheduler.py"]
