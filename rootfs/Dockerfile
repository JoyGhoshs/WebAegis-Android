FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS deps
WORKDIR /app
COPY vendor/harness/package.json vendor/harness/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

FROM --platform=$BUILDPLATFORM golang:bookworm AS gotools
RUN CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go install github.com/tomnomnom/waybackurls@v0.1.0 \
    && mkdir -p /out \
    && find /go/bin -type f -name waybackurls -exec cp {} /out/waybackurls \; \
    && test -s /out/waybackurls

FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive
ARG KALI_MIRROR=http://kali.download/kali/

RUN sed -i "s|http://http.kali.org/kali/|$KALI_MIRROR|" /etc/apt/sources.list.d/kali.sources \
    && apt-get update --error-on=any \
    && apt-get install -y --no-install-recommends \
       nodejs chromium fonts-liberation ca-certificates curl python3 python3-pip git jq dnsutils unzip procps \
    && apt-get install -y --no-install-recommends \
       whatweb nmap nikto sqlmap ffuf dalfox nuclei katana whois subfinder amass dnsx httpx-toolkit naabu \
       dnsrecon dnsenum fierce gobuster feroxbuster dirsearch wfuzz arjun wpscan wafw00f commix sslscan \
       testssl.sh joomscan \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY vendor/docker-kali/CVE2PoC/ /opt/CVE2PoC/
RUN pip3 install --no-cache-dir --break-system-packages \
      requests beautifulsoup4 markdown rich argcomplete python-dotenv pyyaml tomli \
    && pip3 install --no-cache-dir --break-system-packages --no-deps /opt/CVE2PoC

COPY --from=gotools /out/waybackurls /usr/local/bin/waybackurls

RUN set -e; \
    curl -fsSL --retry 3 -o /tmp/vulnx.zip https://github.com/projectdiscovery/vulnx/releases/download/v2.1.2/vulnx_2.1.2_linux_arm64.zip; \
    unzip -q /tmp/vulnx.zip -d /tmp/vulnx; \
    install -m 0755 "$(find /tmp/vulnx -maxdepth 2 -type f -name vulnx)" /usr/local/bin/vulnx; \
    curl -fsSL --retry 3 -o /tmp/interactsh.zip https://github.com/projectdiscovery/interactsh/releases/download/v1.4.1/interactsh-client_1.4.1_linux_arm64.zip; \
    echo "53cb19b97fa39ffe152903f61ca0359a2a98b413e9d1d78250d604f0f4308579  /tmp/interactsh.zip" | sha256sum -c -; \
    unzip -q /tmp/interactsh.zip -d /tmp/interactsh; \
    install -m 0755 /tmp/interactsh/interactsh-client /usr/local/bin/interactsh-client; \
    curl -fsSL --retry 3 -o /tmp/templates.zip https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip; \
    unzip -q /tmp/templates.zip -d /tmp; \
    mkdir -p /opt/nuclei-templates; \
    cp -a /tmp/nuclei-templates-main/. /opt/nuclei-templates/; \
    ln -sf "$(command -v httpx-toolkit)" /usr/local/bin/pd-httpx; \
    rm -rf /tmp/vulnx /tmp/vulnx.zip /tmp/interactsh /tmp/interactsh.zip /tmp/templates.zip /tmp/nuclei-templates-main

COPY vendor/harness/ /opt/webaegis/harness/
COPY --from=deps /app/node_modules /opt/webaegis/harness/node_modules
RUN sed -i "s/\['-host', target, '-silent'/['-host', target, '-s', 'c', '-silent'/" /opt/webaegis/harness/src/tool-catalog.js \
    && grep -q "'-s', 'c', '-silent'" /opt/webaegis/harness/src/tool-catalog.js
COPY vendor/docker-kali/tools_server.py /opt/webaegis/tools_server.py
COPY vendor/docker-kali/wordlists/ /opt/wordlists/
COPY rootfs/start.sh rootfs/smoke.mjs rootfs/toolcheck.py rootfs/check.sh /opt/webaegis/

RUN mkdir -p /workspace /opt/webaegis/harness/data \
    && cd /opt/wordlists \
    && (bash fetch-seclists.sh --small || echo "using bundled wordlists") \
    && rm -rf /opt/wordlists/.cache \
    && chmod 1777 /workspace /tmp \
    && chmod 755 /opt/webaegis/start.sh \
    && node --version && chromium --version \
    && python3 /opt/webaegis/toolcheck.py --presence
