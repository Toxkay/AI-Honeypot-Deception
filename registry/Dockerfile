FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv
WORKDIR /srv
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY common ./common
COPY registry ./registry
COPY edge/gate.yaml ./edge/gate.yaml
ENV PATH=/srv/.venv/bin:$PATH
EXPOSE 8001
CMD ["uvicorn", "registry.main:app", "--host", "0.0.0.0", "--port", "8001"]
