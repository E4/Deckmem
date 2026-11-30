BINARY  := deckmem
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
PREFIX  ?= /var/lib/deckmem

.PHONY: all build test vet run target clean install

all: vet test build

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) .

test:
	CGO_ENABLED=0 go test ./...

vet:
	go vet ./...

# Local run without sudo (run as root, or point -scanmem at a test binary).
run: build
	./$(BINARY) -listen :8443

target:
	CGO_ENABLED=0 go build -o target ./tools/target

clean:
	rm -f $(BINARY) target

# Installs the binary and systemd unit on the Steam Deck (run with sudo).
install: build
	install -d -o memserver -g memserver -m 0750 $(PREFIX)
	install -m 0755 $(BINARY) $(PREFIX)/$(BINARY)
	install -m 0644 deploy/deckmem.service /etc/systemd/system/deckmem.service
	install -m 0440 deploy/sudoers-deckmem /etc/sudoers.d/deckmem
	visudo -cf /etc/sudoers.d/deckmem
	systemctl daemon-reload
