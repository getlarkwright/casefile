# Casefile: web page, JSON API and MCP endpoint in one small container.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=8080
WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY casefile ./casefile
RUN pip install --no-cache-dir . && useradd --system --no-create-home casefile
USER casefile

EXPOSE 8080
# CASEFILE_HOSTS must name the public host this runs behind, or /mcp refuses requests.
CMD ["python", "-m", "casefile.server"]
