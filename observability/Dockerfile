FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv
WORKDIR /srv
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY common ./common
COPY observability ./observability
COPY eval ./eval
ENV PATH=/srv/.venv/bin:$PATH
CMD ["python", "-m", "observability.ingest"]
