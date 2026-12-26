FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    NODE_ENV=production \
    PORT=7788 \
    HOST=0.0.0.0 \
    CHROME_PATH=/usr/bin/chromium

# Chromium + fonts for Playwright-core headless crawling/browser agent (no bundled browser download).
# Also python3/pip/git/jq so the agent can run scripts and install missing tools on demand.
RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium ca-certificates curl fonts-liberation python3 python3-pip git jq \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY . .
RUN mkdir -p /app/data

ARG TARGETARCH=amd64
RUN set -e; \
    case "$TARGETARCH" in \
      amd64) url="https://github.com/projectdiscovery/interactsh/releases/download/v1.4.1/interactsh-client_1.4.1_linux_amd64.zip"; sha="1b7e2f1c2f61b36b8d3ce9857f0f338ad7dba47c32274465c77e868bcbc5eeeb" ;; \
      arm64) url="https://github.com/projectdiscovery/interactsh/releases/download/v1.4.1/interactsh-client_1.4.1_linux_arm64.zip"; sha="53cb19b97fa39ffe152903f61ca0359a2a98b413e9d1d78250d604f0f4308579" ;; \
      *) echo "[build] unsupported TARGETARCH=$TARGETARCH for interactsh-client"; exit 0 ;; \
    esac; \
    curl -fsSL --retry 3 --max-time 180 -o /tmp/interactsh.zip "$url"; \
    echo "$sha  /tmp/interactsh.zip" | sha256sum -c -; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/interactsh.zip').extractall('/tmp/interactsh')"; \
    install -m 0755 /tmp/interactsh/interactsh-client /usr/local/bin/interactsh-client; \
    rm -rf /tmp/interactsh.zip /tmp/interactsh; \
    command -v interactsh-client && interactsh-client -version

# Runs as root inside the container so the agent's shell_run/tool_install tools can install
# packages on demand (equivalent to a disposable pentest VM). The container is the sandbox.
USER root
EXPOSE 7788

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["sh", "-c", "curl -fsS \"http://127.0.0.1:${PORT:-7788}/api/health\" >/dev/null || exit 1"]

CMD ["node", "src/server.js"]
