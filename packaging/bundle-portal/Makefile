# Stage the user-side portal and trusted opener, not the developer CLI.
# Cache refresh and default application selection belong to the distributor/user.
PROFILE ?= release
BINARY ?= ../../target/$(PROFILE)/bundle-portal
DESTDIR ?=

.PHONY: install install-core install-notification-identity
install: install-core install-notification-identity
	install -Dm644 io.github.fakelog.Bundle.Portal.desktop "$(DESTDIR)/usr/share/applications/io.github.fakelog.Bundle.Portal.desktop"
	install -Dm644 ../../crates/bundle-xdg/src/bundle-package.xml "$(DESTDIR)/usr/share/mime/packages/io.github.fakelog.Bundle.xml"

# Opt out of desktop registration in a clean staging directory.
install-core:
	install -Dm755 "$(BINARY)" "$(DESTDIR)/usr/bin/bundle-portal"
	install -Dm644 io.github.fakelog.Bundle.Portal.service "$(DESTDIR)/usr/share/dbus-1/services/io.github.fakelog.Bundle.Portal.service"

# Pure data: no activation service, executable, or user/session changes.
install-notification-identity:
	install -Dm644 io.github.fakelog.Bundle.Notifications.desktop "$(DESTDIR)/usr/share/applications/io.github.fakelog.Bundle.Notifications.desktop"
