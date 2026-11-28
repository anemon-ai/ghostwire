GO_FILES := $(shell find . -type f -name '*.go')
BIN      := ghostwire

.PHONY: all race caps docker clean rst-drop rst-drop-remove

# Build only. Does not touch the host firewall.
all: $(BIN)

# Static binary: pure Go, no libpcap. Raw sockets need CAP_NET_RAW: run as
# root, or once `make caps` to let an ordinary user run it.
$(BIN): $(GO_FILES)
	CGO_ENABLED=0 go build -trimpath -o $(BIN) ./cmd/ghostwire

caps: $(BIN)
	sudo setcap cap_net_raw+ep $(BIN)

race: $(GO_FILES)
	go build -race -o $(BIN) ./cmd/ghostwire

docker:
	docker build -t ghostwire .

# Ghostwire handles TCP sessions the kernel did not open, so the kernel's RSTs
# for the scanning source IP must be dropped while it runs. These targets are
# separate from the build on purpose: the rule is usually owned by the scan
# pipeline (enabled for the probe phase, removed afterwards).
#   make rst-drop source-ip=192.0.2.10
#   make rst-drop-remove source-ip=192.0.2.10
IPT = $(if $(findstring .,$(source-ip)),iptables,ip6tables)

rst-drop:
	@test -n "$(source-ip)" || { echo "usage: make rst-drop source-ip=<addr>"; exit 1; }
	sudo $(IPT) -A OUTPUT -p tcp --tcp-flags RST RST -s $(source-ip) -j DROP

rst-drop-remove:
	@test -n "$(source-ip)" || { echo "usage: make rst-drop-remove source-ip=<addr>"; exit 1; }
	sudo $(IPT) -D OUTPUT -p tcp --tcp-flags RST RST -s $(source-ip) -j DROP

clean:
	go clean ./...
	rm -f $(BIN)
