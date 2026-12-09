ARG COORDINATOR_IMAGE=trustspan-coordinator:local
FROM ${COORDINATOR_IMAGE}
USER 0:0
RUN apt-get update && apt-get install -y --no-install-recommends nginx && rm -rf /var/lib/apt/lists/*
