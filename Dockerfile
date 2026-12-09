# Images are pinned by digest: a tag can move to other content.
FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

FROM python:3.14.11-alpine3.25@sha256:7007885d2bc011d23525c64a6215967566b740c187a0a4e40acbee8d988ad624 AS build-stage
WORKDIR /app
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1

# Dependencies only: this layer stays cached until pyproject.toml or uv.lock change.
COPY pyproject.toml uv.lock /app/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

# Alpine, not Debian: Debian leaves HIGH CVEs without a fix, which fail the
# Trivy gate of the deploy workflow.
FROM python:3.14.11-alpine3.25@sha256:7007885d2bc011d23525c64a6215967566b740c187a0a4e40acbee8d988ad624 AS production-stage
# The alpine base lags Alpine's package repository: take every fixed package.
# The app needs no pip, and pip ships a vendored setuptools that Trivy reports.
RUN apk upgrade --no-cache && python -m pip uninstall -y pip
EXPOSE 8000
WORKDIR /app
COPY --from=build-stage /app/.venv /app/.venv
COPY start.sh /app/
COPY api /app/api
ENV PATH="/app/.venv/bin:${PATH}" PYTHONUNBUFFERED=1

# nobody: the proxy writes no file.
USER 65534
ENTRYPOINT ["sh", "start.sh"]
