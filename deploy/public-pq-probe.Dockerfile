FROM node:24.22.3-bookworm-slim
WORKDIR /app
COPY src/public-pq-probe.mjs src/https-assessment.mjs src/https-authentication.mjs src/tls-observation.mjs ./src/
ENV BIND_HOST=0.0.0.0 PORT=8789
USER 1000:1000
EXPOSE 8789
ENTRYPOINT ["node", "src/public-pq-probe.mjs"]
