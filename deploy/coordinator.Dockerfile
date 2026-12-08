FROM node:24.22.3-bookworm-slim
ARG TARGETARCH
ARG KUBECTL_VERSION=v1.36.1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && curl --fail --silent --show-error --location --retry 3 "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/$TARGETARCH/kubectl" -o /tmp/kubectl \
    && curl --fail --silent --show-error --location --retry 3 "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/$TARGETARCH/kubectl.sha256" -o /tmp/kubectl.sha256 \
    && echo "$(cat /tmp/kubectl.sha256)  /tmp/kubectl" | sha256sum --check \
    && install -m 0755 /tmp/kubectl /usr/local/bin/kubectl \
    && rm -f /tmp/kubectl /tmp/kubectl.sha256 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev && npm cache clean --force
COPY src/ ./src/
COPY console/ ./console/
ARG SOURCE_REVISION
RUN if [ -n "$SOURCE_REVISION" ]; then \
      printf '%s\n' "$SOURCE_REVISION" | grep -Eq '^[a-f0-9]{40}$' && \
      printf '%s\n' "$SOURCE_REVISION" > /app/SOURCE_COMMIT; \
    fi
USER 1000:1000
EXPOSE 8788
ENTRYPOINT ["node", "src/release-server.mjs"]
CMD ["/etc/trustspan/config/config.json", "/var/lib/trustspan/release.sqlite"]
