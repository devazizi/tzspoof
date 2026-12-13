GO ?= go
CC ?= cc
PYTHON ?= $(abspath ../../.venv/bin/python)
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
BIN ?= ../bin/ghostjail
PRELOAD = internal/preload/libtzspoof.so

.PHONY: all test unit integration vet install clean

all: $(BIN)
	mkdir -p bin
	@if [ "$(abspath $(BIN))" != "$(abspath bin/ghostjail)" ]; then \
		ln -sfn $(abspath $(BIN)) bin/ghostjail; \
	fi

$(PRELOAD): internal/preload/source/hooks.c internal/preload/embed.go
	cd internal/preload && $(CC) -Wall -Wextra -O2 -D_GNU_SOURCE -fstack-protector-strong -fPIC -shared source/hooks.c -o libtzspoof.so -ldl

$(BIN): $(shell find cmd internal -name '*.go') go.mod go.sum $(PRELOAD)
	mkdir -p $(dir $(BIN))
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '-s -w' -o $@ ./cmd/ghostjail

vet: $(PRELOAD)
	$(GO) vet ./...

unit: $(PRELOAD)
	$(GO) test ./...

integration: all
	GHOSTJAIL_BIN=$(abspath $(BIN)) $(PYTHON) -I tests/test_ghostjail.py

test: vet unit integration

install: all
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(BIN) $(DESTDIR)$(BINDIR)/ghostjail
	ln -sfn ghostjail $(DESTDIR)$(BINDIR)/tzspoof

clean:
	$(GO) clean ./...
