# Fnet in a container: tshark is installed, the WebUI listens on 0.0.0.0
# inside the container (publish it on loopback only, e.g.
# `docker run -p 127.0.0.1:8765:8765`).
# BuildKit is used for the Cargo cache mounts in the build stage (default in
# Docker 23+ and GitHub Actions); build artifacts stay out of the final image.
FROM rust:1-slim-bookworm AS build

WORKDIR /src
COPY rust ./rust
WORKDIR /src/rust
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/rust/target \
    cargo build --release --locked -p fnet-cli --bin fnet \
    && install -m 0755 target/release/fnet /usr/local/bin/fnet

FROM debian:bookworm-slim

ENV FNET_HOME=/data

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        tshark ca-certificates curl libcap2-bin \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* \
    && groupadd --system fnet \
    && useradd --system --gid fnet --home-dir /data --create-home fnet \
    && (setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap || true)

COPY --from=build /usr/local/bin/fnet /app/fnet
COPY rust/assets /app/assets
COPY rust/webui/static /app/webui/static
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh /app/fnet \
    && mkdir -p /data /captures \
    && chown -R fnet:fnet /data /captures

USER fnet
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8765
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8765/api/health || exit 1

ENTRYPOINT ["/entrypoint.sh"]
