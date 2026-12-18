#!/bin/bash
# Build the RPMs for AlmaLinux 9 inside an almalinux:9 container.
#
# AlmaLinux 9's golang package may be older than the Go 1.26 this code needs,
# so by default a Go toolchain from go.dev is used (--without system_go).
# Set USE_SYSTEM_GO=1 to build with the distribution's golang instead.
set -euo pipefail

cd "$(dirname "$0")/../.."
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
IMAGE=${IMAGE:-almalinux:9}
GO_VERSION=${GO_VERSION:-1.26.0}

"$ENGINE" run --rm -v "$PWD:/src:Z" -w /src \
    -e GO_VERSION="$GO_VERSION" -e USE_SYSTEM_GO="${USE_SYSTEM_GO:-}" \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    "$IMAGE" bash -euo pipefail -c '
        dnf -y -q install rpm-build make tar gzip findutils
        opts=""
        if [ -n "$USE_SYSTEM_GO" ]; then
            dnf -y -q install "golang >= 1.26"
        else
            arch=$(uname -m); case $arch in x86_64) arch=amd64;; aarch64) arch=arm64;; esac
            curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz" | tar -C /usr/local -xz
            export PATH=/usr/local/go/bin:$PATH
            opts="--without system_go"
        fi
        export HOME=/tmp GOCACHE=/tmp/gocache
        make rpm RPMBUILD_OPTS="$opts"
        chown -R "$HOST_UID:$HOST_GID" dist
    '
