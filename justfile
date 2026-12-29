# SPDX-License-Identifier: MIT
#
# Building, testing and packaging bpfrag. CI runs these same recipes, so
# what passes here is what passes there.
#
#   just               list the recipes
#   just pre-commit    format, clippy and unit tests (no root)
#   just ci            everything CI's test job runs (uses sudo)
#
# Nothing here is needed to build bpfrag: it's a plain cargo project
# (`cargo build --release`), and `just install` is the list of files a
# package needs. Each recipe is a few commands that can be run by hand.

bin := "target/release/bpfrag"
version := `sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1`
msrv := `sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml | head -n1`
# Root in a container, sudo on a desktop or a CI runner.
sudo := if `id -u` == "0" { "" } else { "sudo" }

# Where `just install` puts things; DESTDIR and PREFIX as with make.
destdir := env_var_or_default("DESTDIR", "")
prefix := env_var_or_default("PREFIX", "/usr")
sysconfdir := env_var_or_default("SYSCONFDIR", "/etc")
unitdir := env_var_or_default("UNITDIR", "/usr/lib/systemd/system")
dbusdir := env_var_or_default("DBUSDIR", "/usr/share/dbus-1/system.d")

# List the recipes
default:
    @just --list --unsorted

# ---- build and test: CI's test job runs these, in this order ------------

# Check formatting
fmt-check:
    cargo fmt --check

# Clippy and the docs, with warnings as errors
lint:
    cargo clippy --locked --all-targets -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --document-private-items

# Unit tests, and those of docs/scripts (no root)
test:
    cargo test --locked
    PYTHONDONTWRITEBYTECODE=1 python3 docs/scripts/test_matches.py

# Build the release binary
build:
    cargo build --locked --release

# Dependencies: known vulnerabilities, licences, sources (needs cargo-deny)
deny:
    cargo deny --locked check

# Write LICENSE-THIRD-PARTY, the licences of the crates in the binary: after one comes or goes (needs python3)
third-party:
    packaging/third-party.py

# Fail if LICENSE-THIRD-PARTY isn't up to date
third-party-check:
    packaging/third-party.py --check

# The unit's sandboxing must not get weaker: systemd's exposure score, 0 to 10,
# may not rise above 3.1 (needs systemd-analyze 250+)
unit-security:
    systemd-analyze security --offline=yes --threshold=31 dist/bpfrag.service

# What this machine and kernel support; informational, never fails (root)
check-system: build
    -{{ sudo }} {{ bin }} --check

# Packet vectors through both tc programs on this kernel (root)
selftest: build
    {{ sudo }} {{ bin }} --selftest

# The selftest with many more random packets (a failure prints the seed that repeats it)
fuzz packets="200000" seed="": build
    {{ sudo }} env BPFRAG_FUZZ_PACKETS={{ packets }} {{ if seed != "" { "BPFRAG_FUZZ_SEED=" + seed } else { "" } }} {{ bin }} --selftest

# End-to-end on a real kernel: network namespace, fake game, crash recovery, D-Bus
# (root, python3-pytest). One test: just e2e -k stall
e2e *args: build
    {{ sudo }} env PYTHONDONTWRITEBYTECODE=1 python3 -m pytest tests/e2e --bpfrag={{ bin }} {{ args }}

# The same, run by systemd under all of the unit's restrictions (root)
e2e-unit *args: build
    {{ sudo }} env PYTHONDONTWRITEBYTECODE=1 python3 -m pytest tests/e2e --bpfrag={{ bin }} --unit {{ args }}

# Everything CI's test job runs
ci: fmt-check lint test build check-system selftest e2e e2e-unit

# Format, clippy and unit tests: quick, no root, before committing
pre-commit: fmt-check lint test

# Format the code
fmt:
    cargo fmt

# Check it builds with the oldest supported Rust (rust-version in Cargo.toml)
msrv toolchain=msrv:
    cargo +{{ toolchain }} check --locked --all-targets

# ---- install ---------------------------------------------------------------

# Install the binary, unit, man page, D-Bus policy and (if absent) config, with sudo where it's needed
install:
    #!/bin/sh
    set -eu
    test -x {{ bin }} || { echo "{{ bin }} not built: run 'just build' first (not as root)"; exit 1; }
    # put MODE FILE TARGET: with sudo only where you can't write yourself
    # (the system, not a PREFIX in your home), and never into a DESTDIR
    put() {
        d=$(dirname "$3")
        while [ ! -d "$d" ]; do d=$(dirname "$d"); done
        as=
        if [ -z "{{ destdir }}" ] && [ ! -w "$d" ]; then as="{{ sudo }}"; fi
        echo "$as install -Dm$1 $2 $3"
        $as install -Dm"$1" "$2" "$3"
    }
    put 755 {{ bin }} "{{ destdir }}{{ prefix }}/bin/bpfrag"
    put 644 dist/bpfrag.service "{{ destdir }}{{ unitdir }}/bpfrag.service"
    put 644 dist/bpfrag.8 "{{ destdir }}{{ prefix }}/share/man/man8/bpfrag.8"
    put 644 dist/com.performativenonsense.Bpfrag1.conf "{{ destdir }}{{ dbusdir }}/com.performativenonsense.Bpfrag1.conf"
    for f in default/bpfrag:dist/bpfrag.default bpfrag/bpfrag.toml:dist/bpfrag.toml; do
        t="{{ destdir }}{{ sysconfdir }}/${f%%:*}"
        test -e "$t" || put 644 "${f#*:}" "$t"
    done
    echo
    echo "Installed. Next: sudo systemctl daemon-reload && sudo systemctl reload dbus && sudo systemctl enable --now bpfrag"

# Stop the service and remove what `just install` put in place, not the config (asks first)
[confirm]
uninstall:
    -systemctl disable --now bpfrag 2>/dev/null
    rm -f "{{ destdir }}{{ prefix }}/bin/bpfrag" "{{ destdir }}{{ unitdir }}/bpfrag.service" \
        "{{ destdir }}{{ prefix }}/share/man/man8/bpfrag.8" \
        "{{ destdir }}{{ dbusdir }}/com.performativenonsense.Bpfrag1.conf"
    @echo "Left {{ sysconfdir }}/default/bpfrag and {{ sysconfdir }}/bpfrag/ in place."

# ---- packages: CI's deb, rpm and arch jobs run these -----------------------

# Debian/Ubuntu package in target/debian/ (needs cargo-deb)
deb:
    cargo deb --locked

# lintian on the .deb
deb-lint:
    lintian --suppress-tags initial-upload-closes-no-bugs target/debian/*.deb

# Install the .deb, run it, remove and purge it (root; for a container or VM)
deb-smoke:
    {{ sudo }} apt-get install -y ./target/debian/*.deb
    bpfrag --version
    bpfrag --dump-config >/dev/null
    {{ sudo }} apt-get remove -y bpfrag
    {{ sudo }} apt-get purge -y bpfrag
    test ! -e /etc/bpfrag

# The binary, unit, man page, configs and licences, for any glibc distro
tarball: build
    #!/bin/sh
    set -eu
    d=bpfrag-{{ version }}-$(uname -m)-linux
    rm -rf "target/$d"
    mkdir -p "target/$d"
    cp {{ bin }} dist/bpfrag.service dist/bpfrag.8 dist/bpfrag.toml dist/bpfrag.default \
        dist/com.performativenonsense.Bpfrag1.conf README.md LICENSE LICENSE-GPL-2.0 \
        LICENSE-THIRD-PARTY "target/$d/"
    tar -C target -czf "target/$d.tar.gz" "$d"
    echo "target/$d.tar.gz"

# Fedora .src.rpm and .rpm in target/rpm/, built offline from committed files
rpm:
    packaging/rpm/build.sh

# Only the .src.rpm, for COPR or mock
srpm:
    packaging/rpm/build.sh --srpm

# rpmlint on the packages
rpm-lint:
    rpmlint -r packaging/rpm/bpfrag.rpmlintrc target/rpm/RPMS/*/*.rpm target/rpm/SRPMS/*.rpm

# Install the .rpm, run it, remove it (root; for a container or VM)
rpm-smoke:
    {{ sudo }} dnf -y install target/rpm/RPMS/*/bpfrag-[0-9]*.rpm
    bpfrag --version
    bpfrag --dump-config >/dev/null
    {{ sudo }} dnf -y remove bpfrag

# Arch package in target/arch/, from committed files, for any x86-64 CPU (not as root)
arch *args:
    packaging/arch/build.sh {{ args }}

# Not on packaging/arch/PKGBUILD: it builds the checkout it's in, and
# namcap calls the $startdir that takes an error.

# namcap on the Arch package and its PKGBUILD; its errors fail, its warnings don't
arch-lint:
    #!/bin/sh
    set -eu
    out=$(namcap target/arch/PKGBUILD target/arch/*.pkg.tar.zst)
    echo "$out"
    ! echo "$out" | grep -q ' E: '

# Install the Arch package, run it, remove it (root; for a container or VM)
arch-smoke:
    {{ sudo }} pacman -U --noconfirm target/arch/*.pkg.tar.zst
    bpfrag --version
    bpfrag --dump-config >/dev/null
    {{ sudo }} pacman -Rns --noconfirm bpfrag
    test ! -e /usr/bin/bpfrag
    test ! -e /etc/bpfrag

# ---- releases --------------------------------------------------------------

# Set a new version everywhere it's recorded, e.g. just bump 1.2.3 "What changed"
bump new *note:
    packaging/bump-version.sh {{ new }} {{ quote(note) }}

# Fail unless TAG is v<the version in Cargo.toml> (CI's release job)
check-tag tag:
    @test "{{ tag }}" = "v{{ version }}" || { echo "tag {{ tag }}, but Cargo.toml says {{ version }}: run 'just bump'"; exit 1; }

# Your editor asks for the notes, or add --notes FILE. Needs tagalong 0.8, and gh, signed in once with: gh auth login
# A whole release of the commit you are at: waits for CI, tags it, waits for the packages, signs and publishes them
release tag *more: (check-tag tag)
    tagalong release {{ tag }} --install-notes {{ more }}

# Only its last step, for a tag that is pushed already
sign tag *more:
    tagalong sign https://github.com/shanefagan/bpfrag {{ tag }} --install-notes {{ more }}

# Remove build output
clean:
    cargo clean
