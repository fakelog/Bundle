# Optional guard-only authoring/staging. No distro integration, unit,
# daemon, desktop runtime, release publishing, sudo or host activation.
override TARGET := x86_64-unknown-linux-musl
CARGO ?= cargo
GUARD_TARGET_DIR ?= ../../target/service-guard
BUILT_BINARY := $(abspath $(GUARD_TARGET_DIR))/$(TARGET)/release/bundle-service-guard
BINARY ?= $(BUILT_BINARY)
OFFLINE ?= 0
DESTDIR ?=
EXPECTED_SHA256 ?=

.PHONY: build verify install install-core

# Dedicated target directory and exact static ET_EXEC flags. Select the
# checkout's pinned Rust toolchain before invocation. Do not inherit
# encoded RUSTFLAGS or change desktop/CLI/runtime artifacts.
build:
	@test "$$(id -u)" -ne 0 || { echo "Guard build must be rootless" >&2; exit 2; }
	@case "$(OFFLINE)" in 0|1) ;; *) echo "OFFLINE must be 0 or 1" >&2; exit 2;; esac
	cd ../.. && env -u CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_DIR="$(abspath $(GUARD_TARGET_DIR))" 		RUSTFLAGS="-C relocation-model=static -C target-feature=+crt-static" 		"$(CARGO)" build --locked --release --target "$(TARGET)" -p bundle-service-guard $(if $(filter 1,$(OFFLINE)),--offline)
	$(MAKE) verify BINARY="$(BUILT_BINARY)"

# Never invoke the guard to observe its ABI or identity. The existing
# general static ELF gate permits static PIE; this guard lane is stricter.
verify:
	@test "$$(id -u)" -ne 0 || { echo "Guard verification must be rootless" >&2; exit 2; }
	@set -eu; 		binary="$(BINARY)"; 		test -f "$$binary" && test ! -L "$$binary" || { echo "Expected a regular guard artifact" >&2; exit 2; }; 		size=$$(stat -c %s -- "$$binary"); 		test "$$size" -ge 64 && test "$$size" -le 33554432 || { echo "Invalid guard artifact size" >&2; exit 2; }; 		bash ../../tests/static-elf.sh "$$binary"; 		header=$$(LC_ALL=C readelf -Wh "$$binary"); 		segments=$$(LC_ALL=C readelf -Wl "$$binary"); 		printf '%s\n' "$$header" | grep -Eq 'Data: +2.s complement, little endian'; 		printf '%s\n' "$$header" | grep -Eq 'Type: +EXEC '; 		if printf '%s\n' "$$segments" | grep -Eq '^ +((INTERP)|(DYNAMIC))[[:space:]]'; then 			echo "Guard requires ET_EXEC without INTERP or DYNAMIC" >&2; exit 2; 		fi; 		sha256sum -- "$$binary"

install: install-core

# Deliberately require an explicit empty, private, canonical staging root.
# Host ownership and atomic provisioning belong to the OS administrator;
# this target never writes directly into a live /usr tree.
install-core: verify
	@set -eu; 		test "$$(id -u)" -ne 0 || { echo "Guard staging must be rootless" >&2; exit 2; }; 		dest="$(DESTDIR)"; binary="$(BINARY)"; expected="$(EXPECTED_SHA256)"; 		case "$$dest" in /*) ;; *) echo "Explicit absolute DESTDIR required" >&2; exit 2;; esac; 		test "$$dest" != / && test -d "$$dest" && test ! -L "$$dest"; 		test "$$(realpath -e -- "$$dest")" = "$$dest"; 		test "$$(stat -c %u -- "$$dest")" = "$$(id -u)" && test "$$(stat -c %a -- "$$dest")" = 700; 		test -z "$$(find "$$dest" -mindepth 1 -maxdepth 1 -print -quit)" || { echo "Guard staging requires an empty DESTDIR" >&2; exit 2; }; 		printf '%s\n' "$$expected" | grep -Eq '^[0-9a-f]{64}$$'; 		test "$$(sha256sum -- "$$binary" | cut -c1-64)" = "$$expected" || { echo "Guard artifact SHA-256 mismatch" >&2; exit 2; }; 		out="$$dest/usr/lib/bundle/bundle-service-guard"; 		install -Dm755 -- "$$binary" "$$out"; 		test "$$(stat -c %a -- "$$out")" = 755; 		test "$$(sha256sum -- "$$out" | cut -c1-64)" = "$$expected" || { echo "Staged guard SHA-256 mismatch" >&2; exit 2; }; 		printf '%s  %s\n' "$$expected" "$$out"
