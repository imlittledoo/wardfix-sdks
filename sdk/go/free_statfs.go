//go:build linux || darwin

package wardfix

import "syscall"

// freeSpace is the room left in the folder, or -1 when it cannot be told.
func freeSpace(folder string) int64 {
	var st syscall.Statfs_t
	if syscall.Statfs(folder, &st) != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}
