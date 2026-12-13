#!/bin/bash
# Build the pixelated gost binary from this fork.
#
#   sudo bash pixelated-build/build.sh [x-ref] [output]
#
#   x-ref   branch/tag/commit of github.com/amirnh2/x to build (default: master)
#   output  where to put the binary (default: /root/gostbuild/gost_<x-ref>)
#   ARCH=arm64 for the arm build (default amd64)
#
# The gost program itself is upstream github.com/go-gost/gost at APP_REV with
# app_gomod.patch applied (replace github.com/go-gost/x => ../go-gost-x, plus
# the go-reuseport dependency). All our code lives in this repo.
#
# Run as root on linux: with the default layout (/root/gostbuild, /root/go-sdk,
# /root/gp) and Go 1.26.5 the result is BYTE-IDENTICAL to the fleet binaries,
# e.g. x-ref prod-sticky-retry -> sha256 76aef843765a2f8f... (gost_sticky_retry).
# Other paths or Go versions build the same code with different bytes.
set -ex
REF=${1:-master}
ARCH=${ARCH:-amd64}
OUT=${2:-/root/gostbuild/gost_${REF//\//_}}
GO_VERSION=1.26.5
APP_REV=c7d793c619e3690f091dd98ac9b4085e212db26f
X_REPO=https://github.com/amirnh2/x.git
HERE=$(cd "$(dirname "$0")" && pwd)
case "$HERE" in /root/gostbuild/*) echo "run build.sh from a checkout outside /root/gostbuild (it is wiped)"; exit 1;; esac

if [ ! -x /root/go-sdk/go/bin/go ] || ! /root/go-sdk/go/bin/go version | grep -q "go$GO_VERSION "; then
  rm -rf /root/go-sdk/go; mkdir -p /root/go-sdk
  curl -sSL https://go.dev/dl/go$GO_VERSION.linux-amd64.tar.gz | tar -xz -C /root/go-sdk
fi
export PATH=/root/go-sdk/go/bin:$PATH GOPATH=/root/gp GOFLAGS=-mod=mod

mkdir -p /root/gostbuild && cd /root/gostbuild
cp "$HERE/app_gomod.patch" /root/gostbuild/app_gomod.patch.tmp
rm -rf go-gost-app go-gost-x
git clone -q https://github.com/go-gost/gost.git go-gost-app
git -C go-gost-app checkout -q $APP_REV
git -C go-gost-app apply /root/gostbuild/app_gomod.patch.tmp
rm -f /root/gostbuild/app_gomod.patch.tmp
git clone -q $X_REPO go-gost-x
git -C go-gost-x checkout -q "$REF"
git -C go-gost-x log --oneline -1

cd go-gost-app
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH nice -n 19 go build -p 1 -o "$OUT" ./cmd/gost
[ "$ARCH" = amd64 ] && "$OUT" -V
sha256sum "$OUT"
