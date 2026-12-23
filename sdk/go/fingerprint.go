package wardfix

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unsafe"
)

func hex8(v uint32) string { return fmt.Sprintf("%08x", v) }

func linuxFingerprint() []string {
	var parts []string
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/dmi/id/product_uuid"} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		ascii := make([]byte, 0, len(b))
		for _, c := range b {
			if c < 0x80 {
				ascii = append(ascii, c)
			}
		}
		if v := strings.TrimSpace(string(ascii)); v != "" {
			parts = append(parts, path+":"+v)
		}
	}
	return parts
}

func macFingerprint() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "IOPlatformUUID") {
			if i := strings.Index(line, "="); i >= 0 {
				return []string{"mac:" + strings.Trim(strings.TrimSpace(line[i+1:]), `"`)}
			}
		}
	}
	return nil
}

func nodeFingerprint() string {
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 && len(i.HardwareAddr) == 6 && string(i.HardwareAddr) != "\x00\x00\x00\x00\x00\x00" {
			return "node:" + hex.EncodeToString(i.HardwareAddr)
		}
	}
	return "node:000000000000"
}

// rawFingerprint is the same text every Wardfix SDK builds on this computer (SPEC section 4).
func rawFingerprint() []byte {
	var parts []string
	switch runtime.GOOS {
	case "windows":
		parts = systemFingerprint()
	case "darwin":
		parts = macFingerprint()
	default:
		parts = linuxFingerprint()
	}
	if len(parts) == 0 {
		parts = []string{nodeFingerprint()}
	}
	return []byte(strings.Join(parts, "|"))
}

// detectPlatform is the system this process runs as: a 32-bit program on 64-bit Windows is "windows-x86".
func detectPlatform() string {
	kind := map[string]string{"amd64": "x64", "arm64": "arm64", "386": "x86"}[runtime.GOARCH]
	system := map[string]string{"windows": "windows", "linux": "linux", "darwin": "macos"}[runtime.GOOS]
	if system == "" || kind == "" || (kind == "x86" && system != "windows") || unsafe.Sizeof(uintptr(0)) == 4 && system != "windows" {
		return "other"
	}
	return system + "-" + kind
}

// ownHash is the hex SHA-256 of the running executable, or "".
func ownHash() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// DetectPlatform is the platform name of this process, as the SDK finds it when Options.Platform is empty.
func DetectPlatform() string { return detectPlatform() }
