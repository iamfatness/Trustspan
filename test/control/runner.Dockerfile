FROM node:24.22.3-bookworm-slim AS node
FROM eclipse-temurin:21.0.13.1_2-jdk-noble AS jdk
FROM buildpack-deps:trixie-scm
ENV JAVA_HOME=/opt/java/openjdk
ENV PATH=${JAVA_HOME}/bin:${PATH}
COPY --from=jdk /opt/java/openjdk /opt/java/openjdk
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY kubectl /usr/local/bin/kubectl
RUN openssl list -tls-groups | grep -q X25519MLKEM768
ENTRYPOINT ["node"]
