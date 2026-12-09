#!/usr/bin/env bash
set -e
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOFLAGS=-mod=vendor
go build -trimpath -ldflags "-s -w" -o ANA-Toolkit-Public.exe .
echo "构建成功: $(ls -lh ANA-Toolkit-Public.exe | awk '{print $5}')"
