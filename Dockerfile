FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN test -f src/opencti_mcp/server.py || (echo 'Missing src/opencti_mcp/server.py' >&2; exit 1)
RUN pip install --no-cache-dir .

# Docker initializes a new named volume from this owned directory.
# SQLite needs write access to the directory as well as the database file.
RUN install -d -m 0700 -o 65532 -g 65532 /data

USER 65532:65532
ENTRYPOINT ["opencti-mcp"]
