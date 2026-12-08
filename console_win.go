//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleOutputCP = kernel32.NewProc("SetConsoleOutputCP")
	procSetConsoleCP       = kernel32.NewProc("SetConsoleCP")
	procSetConsoleTitleW   = kernel32.NewProc("SetConsoleTitleW")
)

func init() {
	// 中文 Windows 控制台默认 GBK，切成 UTF-8 才不会乱码
	procSetConsoleOutputCP.Call(65001)
	procSetConsoleCP.Call(65001)
	title, _ := syscall.UTF16PtrFromString("ANA工具台 · 公开版 0.0.1  ·  by 长安宁")
	procSetConsoleTitleW.Call(uintptr(unsafe.Pointer(title)))
}
