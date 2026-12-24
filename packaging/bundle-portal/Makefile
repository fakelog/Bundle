# Install only the user-side portal and trusted opener, not the developer CLI.
PROFILE ?= release
BINARY ?= ../../target/$(PROFILE)/bundle-portal
DESTDIR ?=

.PHONY: install
install:
	install -Dm755 "$(BINARY)" "$(DESTDIR)/usr/bin/bundle-portal"
	install -Dm644 io.github.fakelog.Bundle.Portal.service "$(DESTDIR)/usr/share/dbus-1/services/io.github.fakelog.Bundle.Portal.service"
