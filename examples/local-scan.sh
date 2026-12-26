#!/bin/sh
# Offline Aperture sensor scan: build in a temp dir, audit this machine,
# and leave no binary behind. No server is needed and the scan itself sends
# nothing off the machine.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

(cd "$root/sensor" && CGO_ENABLED=0 go build -trimpath -o "$tmp/aperture-sensor" ./cmd/aperture-sensor)
"$tmp/aperture-sensor" scan --findings "$@"
