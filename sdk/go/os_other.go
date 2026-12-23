//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package wardfix

import (
	"errors"
	"os"
	"sync"
	"syscall"
)

// No file lock that ends with the process is known here: a lock inside the process stands in (SPEC section 19).
var processLocks sync.Map

func tryLock(f *os.File) bool {
	_, taken := processLocks.LoadOrStore(f.Name(), true)
	return !taken
}

func unlock(f *os.File) { processLocks.Delete(f.Name()) }

func diskFull(err error) bool { return errors.Is(err, syscall.ENOSPC) }

func freeSpace(string) int64 { return -1 }

func systemFingerprint() []string { return nil }
