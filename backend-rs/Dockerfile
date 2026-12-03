# The guardian service image. Build from the repository root, so the web application can be included:
#
#   docker build -f backend-rs/Dockerfile --target service .   # API, jobs and scheduler
#   docker build -f backend-rs/Dockerfile --target with-ui .   # the same, also serving the Angular application
#
# Both run as uid 10001 and listen on 8000.

FROM rust:1.97-slim-bookworm AS build
# A multi-platform build runs this stage once per platform at the same time. The crate cache is shared and locked, so
# two builds never unpack into it at once; each platform keeps its own target directory.
ARG TARGETARCH
WORKDIR /src
COPY backend-rs/Cargo.toml backend-rs/Cargo.lock ./
COPY backend-rs/crates ./crates
RUN --mount=type=cache,id=guardian-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=guardian-target-${TARGETARCH},target=/src/target,sharing=locked \
    cargo build --release --locked -p guardian-server && cp target/release/guardian /guardian

FROM node:26-alpine AS ui
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM gcr.io/distroless/cc-debian12:nonroot AS service
COPY --from=build /guardian /usr/local/bin/guardian
USER 10001:10001
ENV GUARDIAN_LISTEN=0.0.0.0:8000 GUARDIAN_LOG_FORMAT=json
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/guardian"]
CMD ["serve"]

FROM service AS with-ui
COPY --from=ui /app/dist/frontend/browser /srv/ui
ENV GUARDIAN_STATIC_DIR=/srv/ui
