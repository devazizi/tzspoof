GO ?= go
CC ?= cc
PYTHON ?= $(abspath ../.venv/bin/python)
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

.PHONY: all test install clean help

# One executable; tzspoof is a compatibility symlink to the same Go binary.
all:
	$(MAKE) -C ghostjail GO=$(GO) CC=$(CC) BIN=../bin/ghostjail all
	ln -sfn ghostjail bin/tzspoof

test: all
	$(MAKE) -C ghostjail GO=$(GO) vet unit
	GHOSTJAIL_BIN=$(CURDIR)/bin/ghostjail $(PYTHON) -I ghostjail/tests/test_ghostjail.py
	$(PYTHON) -I tests/test_tzspoof.py

install: all
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 bin/ghostjail $(DESTDIR)$(BINDIR)/ghostjail
	ln -sfn ghostjail $(DESTDIR)$(BINDIR)/tzspoof

# Only Go's cache is cleaned here; no tracked legacy objects are deleted.
clean:
	cd ghostjail && $(GO) clean ./...

help:
	@echo "make: build bin/ghostjail and its tzspoof compatibility symlink"
	@echo "make test: Go checks and both hermetic integration suites"
	@echo "make PREFIX=~/.local install: install one executable and alias"
