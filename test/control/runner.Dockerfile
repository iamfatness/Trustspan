FROM node:24.22.3-bookworm-slim AS node
FROM ubuntu:26.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git openssl openjdk-21-jdk-headless \
 && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY kubectl /usr/local/bin/kubectl
ENTRYPOINT ["node"]
