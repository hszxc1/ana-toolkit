# 编译 ANA 工具台 · 公开版（Windows）
# 用法： powershell -ExecutionPolicy Bypass -File scripts\build.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

$env:GOOS        = "windows"
$env:GOARCH      = "amd64"
$env:CGO_ENABLED = "0"

Write-Host "编译中…"
go build -mod=vendor -trimpath -ldflags "-s -w" -o ANA-Toolkit.exe .

if (Test-Path ANA-Toolkit.exe) {
    $mb = [math]::Round((Get-Item ANA-Toolkit.exe).Length / 1MB, 1)
    Write-Host "完成：ANA-Toolkit.exe  ($mb MB)"
    Write-Host ""
    Write-Host "提示：仓库版内置包是占位文件，exe 可运行但 9 个内置工具会提示包缺失。"
    Write-Host "      要完整功能，把真实 zip 放进 assets\tools\ 再编译一次。"
} else {
    Write-Error "编译失败"
}
