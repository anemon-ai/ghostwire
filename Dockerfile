# Build stage: compiles from the local source only (no fetch of upstream code).
FROM golang:1.23.0-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -o /out/ghostwire ./cmd/ghostwire

# Runtime stage: the binary and the libpcap runtime only.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap0.8 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ghostwire /usr/local/bin/ghostwire
ENTRYPOINT ["ghostwire"]
