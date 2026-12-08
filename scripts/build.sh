#!/usr/bin/env bash
# 交叉编译 Windows exe（在 Linux / macOS 上跑）
set -euo pipefail
cd "$(dirname "$0")/.."
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -mod=vendor -trimpath -ldflags "-s -w" -o ANA-Toolkit.exe .
ls -lh ANA-Toolkit.exe
