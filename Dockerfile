# Casefile: web page, JSON API and MCP endpoint in one small container.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=8080
WORKDIR /app

# Exact versions with hashes, exported from uv.lock:
#   uv export --frozen --no-dev --no-emit-project --format requirements-txt -o requirements.txt
COPY requirements.txt ./
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

# The code is copied, not built: a build would fetch setuptools at whatever version is newest.
COPY LICENSE ./
COPY casefile ./casefile
RUN useradd --system --no-create-home casefile
USER casefile

EXPOSE 8080
# CASEFILE_HOSTS must name the public host this runs behind, or /mcp refuses requests.
# Set CASEFILE_TRUST_PROXY=1 only when the proxy in front appends the caller's address to X-Forwarded-For.
CMD ["python", "-m", "casefile.server"]
