FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv
WORKDIR /srv
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY common ./common
COPY registry ./registry
COPY edge ./edge
ENV PATH=/srv/.venv/bin:$PATH
EXPOSE 2222 8080
# Runs the Web proxy by default. For the SSH proxy, use the same image with:
#   command: ["python", "-m", "edge.ssh_proxy"]
CMD ["python", "-m", "edge.web_proxy"]
