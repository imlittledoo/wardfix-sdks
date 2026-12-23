//go:build freebsd || netbsd || openbsd || dragonfly

package wardfix

func freeSpace(string) int64 { return -1 }
