@echo off
chcp 65001 >nul
setlocal
set GOOS=windows
set GOARCH=amd64
set CGO_ENABLED=0
set GOFLAGS=-mod=vendor
go build -trimpath -ldflags "-s -w" -o ANA-Toolkit-Public.exe .
if errorlevel 1 (
  echo.
  echo [构建失败] 需要 Go 1.21+；ui\ 与 assets\ 必须在
  pause
  exit /b 1
)
echo.
echo 构建成功: ANA-Toolkit-Public.exe
dir ANA-Toolkit-Public.exe
