#!/bin/sh
set -ex
VERSION=1.0.1
# this version is the one that is available in both ubuntu 24.04 updates and in 26.04
# this variable needs to be updated in lock-step with the version in debian/control and debian/rules
RUST_VERSION=1.97
PATH=/usr/lib/rust-${RUST_VERSION}/bin:/usr/bin

rm -rf vendor
cargo vendor-filterer --platform "*-unknown-linux-gnu"
tar cfJ ../pam-ssh-agent_${VERSION}.orig-vendor.tar.xz vendor

tar cfJ ../pam-ssh-agent_${VERSION}.orig.tar.xz src examples tests \
 .github LICENSE* *.md create-deb-dsc.sh rust-toolchain.toml Cargo* \
 scripts

debuild -S -sa

backup=$(mktemp -d)
cp -p debian/changelog "$backup/changelog"
cp -p debian/control "$backup/control"
trap 'cp -p "$backup/changelog" debian/changelog; cp -p "$backup/control" debian/control; rm -rf "$backup"' EXIT


sed '1s/resolute/noble/g' "$backup/changelog" > debian/changelog
sources=$(scripts/noble-vendored-sources.py)
VENDORED_SOURCES="$sources" awk '
    /^XS-Vendored-Sources-Rust:/ { print "XS-Vendored-Sources-Rust: " ENVIRON["VENDORED_SOURCES"]; next }
    { print }
' "$backup/control" > debian/control
debuild -S -sa
