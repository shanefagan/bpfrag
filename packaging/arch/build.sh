#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Build the Arch package that goes on the release page, in target/arch/.
#
#   packaging/arch/build.sh          # arguments go to makepkg: -d, -s...
#
# Like the RPM's, it packages committed changes only (git archive HEAD),
# so it works before the version it builds is tagged.
set -eu

cd "$(dirname "$0")/../.."
name=bpfrag
ver=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
here=packaging/arch
if ! grep -qx "pkgver=$ver" "$here/PKGBUILD.release"; then
    echo "$here/PKGBUILD.release: pkgver does not match Cargo.toml ($ver)" >&2
    exit 1
fi

top=$PWD/target/arch
rm -rf "$top"
mkdir -p "$top"
cp "$here/PKGBUILD.release" "$top/PKGBUILD"
cp "$here/bpfrag.install" "$top/"
# makepkg uses a source that's already there instead of downloading it
git archive --format=tar.gz --prefix="$name-$ver/" -o "$top/$name-$ver.tar.gz" HEAD

# For any x86-64 CPU. A distribution's makepkg.conf can be for the machine
# it's on (CachyOS's is -march=native), and flags set in the environment
# don't help: makepkg.conf is read after them. So does a configuration of
# our own, on top of the distribution's.
cat > "$top/makepkg.conf" <<'CONF'
source /etc/makepkg.conf
CFLAGS="-march=x86-64 -mtune=generic -O2 -pipe -fstack-clash-protection -fcf-protection"
CXXFLAGS="$CFLAGS"
RUSTFLAGS="-C target-cpu=x86-64"
CONF
packager=$(sed -n 's/^# Maintainer: //p' "$here/PKGBUILD.release")

cd "$top"
PACKAGER=${PACKAGER:-$packager} PKGDEST=$top SRCDEST=$top BUILDDIR=$top/build \
    PKGEXT=.pkg.tar.zst makepkg --config "$top/makepkg.conf" --force --noconfirm "$@"
ls "$top"/*.pkg.tar.zst
