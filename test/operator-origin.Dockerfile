FROM scratch
COPY https-gate /https-gate
ENTRYPOINT ["/https-gate"]
