//go:build windows

package wardfix

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
	procDiskFree     = kernel32.NewProc("GetDiskFreeSpaceExW")
	procVolumeInfo   = kernel32.NewProc("GetVolumeInformationW")
)

const (
	lockfileFailImmediately = 0x1
	lockfileExclusiveLock   = 0x2
)

func tryLock(f *os.File) bool {
	var ol syscall.Overlapped
	r, _, _ := procLockFileEx.Call(f.Fd(), lockfileExclusiveLock|lockfileFailImmediately, 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
	return r != 0
}

func unlock(f *os.File) {
	var ol syscall.Overlapped
	procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&ol)))
}

// freeSpace is the room left in the folder, or -1 when it cannot be told.
func freeSpace(folder string) int64 {
	p, err := syscall.UTF16PtrFromString(folder)
	if err != nil {
		return -1
	}
	var free uint64
	r, _, _ := procDiskFree.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&free)), 0, 0)
	if r == 0 {
		return -1
	}
	return int64(free)
}

func diskFull(err error) bool {
	var e syscall.Errno
	return errors.As(err, &e) && (e == 39 || e == 112) // ERROR_HANDLE_DISK_FULL, ERROR_DISK_FULL
}

func regString(path, name string) (string, bool) {
	p, _ := syscall.UTF16PtrFromString(path)
	var key syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, p, 0, syscall.KEY_READ|syscall.KEY_WOW64_64KEY, &key) != nil {
		return "", false
	}
	defer syscall.RegCloseKey(key)
	n, _ := syscall.UTF16PtrFromString(name)
	var typ, size uint32
	if syscall.RegQueryValueEx(key, n, nil, &typ, nil, &size) != nil || (typ != syscall.REG_SZ && typ != syscall.REG_EXPAND_SZ) {
		return "", false
	}
	buf := make([]uint16, size/2+1)
	if syscall.RegQueryValueEx(key, n, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size) != nil {
		return "", false
	}
	return syscall.UTF16ToString(buf), true
}

func systemFingerprint() []string {
	var parts []string
	if guid, ok := regString(`SOFTWARE\Microsoft\Cryptography`, "MachineGuid"); ok {
		parts = append(parts, "guid:"+guid)
		// Without MachineGuid both cpu parts are left out too, as programs in use already do it (SPEC section 4).
		for _, name := range []string{"Identifier", "ProcessorNameString"} {
			if v, ok := regString(`HARDWARE\DESCRIPTION\System\CentralProcessor\0`, name); ok {
				parts = append(parts, "cpu:"+name+":"+strings.TrimSpace(v))
			}
		}
	}
	drive, ok := os.LookupEnv("SystemDrive")
	if !ok {
		drive = "C:"
	}
	if root, err := syscall.UTF16PtrFromString(drive + `\`); err == nil {
		var serial uint32
		if r, _, _ := procVolumeInfo.Call(uintptr(unsafe.Pointer(root)), 0, 0, uintptr(unsafe.Pointer(&serial)), 0, 0, 0, 0); r != 0 {
			parts = append(parts, "vol:"+hex8(serial))
		}
	}
	return parts
}
