# Build stage: compiles from the local source only (no fetch of upstream code).
# Pure Go (no libpcap, no cgo): the result is one static binary.
FROM golang:1.27.4-trixie AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends libcap2-bin \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/ghostwire ./cmd/ghostwire \
 && setcap cap_net_raw+ep /out/ghostwire

# Runtime: the binary alone, run as an unprivileged user. Raw sockets need
# CAP_NET_RAW only, carried as a file capability:
#   docker run --cap-drop ALL --cap-add NET_RAW ghostwire ...
FROM scratch
COPY --from=build /out/ghostwire /ghostwire
USER 65532:65532
ENTRYPOINT ["/ghostwire"]
