FROM rust:1.100-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --target x86_64-unknown-linux-musl -p sweeproute-cloud-server

FROM gcr.io/distroless/static-debian12
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/sweeproute-cloud-server /sweeproute-cloud-server
ENV PORT=8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/sweeproute-cloud-server"]
