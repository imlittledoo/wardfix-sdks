package core

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

func validUTF8(s string) bool { return utf8.ValidString(s) }

var (
	reOwnPath   = regexp.MustCompile(`^/api/v1/download/[A-Za-z0-9._\-]{1,300}$`)
	rePrintable = regexp.MustCompile(`^[!-~]+$`)
	reScheme    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*$`)
)

// IsLocal: one of the three names of this computer.
func IsLocal(host string) bool { return host == "localhost" || host == "127.0.0.1" || host == "::1" }

// URLParts is what Python's urlsplit gives for the parts that matter here.
type URLParts struct {
	Scheme, Netloc, Host string
	Port                 int // -1: none
}

// SplitURL reads an address the way the reference SDK does. ok is false where Python raises ValueError.
func SplitURL(u string) (URLParts, bool) {
	p := URLParts{Port: -1}
	rest := u
	if i := strings.IndexByte(u, ':'); i > 0 && reScheme.MatchString(u[:i]) {
		p.Scheme, rest = strings.ToLower(u[:i]), u[i+1:]
	}
	if strings.HasPrefix(rest, "//") {
		netloc := rest[2:]
		if j := strings.IndexAny(netloc, "/?#"); j >= 0 {
			netloc = netloc[:j]
		}
		p.Netloc = netloc
	}
	if strings.Contains(p.Netloc, "[") != strings.Contains(p.Netloc, "]") {
		return p, false
	}
	hostinfo := p.Netloc
	if i := strings.LastIndexByte(hostinfo, '@'); i >= 0 {
		hostinfo = hostinfo[i+1:]
	}
	var host, port string
	if i := strings.IndexByte(hostinfo, '['); i >= 0 {
		bracketed := hostinfo[i+1:]
		j := strings.IndexByte(bracketed, ']')
		if j < 0 {
			return p, false
		}
		host = bracketed[:j]
		if net.ParseIP(host) == nil || !strings.Contains(host, ":") {
			return p, false
		}
		after := bracketed[j+1:]
		if k := strings.IndexByte(after, ':'); k >= 0 {
			port = after[k+1:]
		}
	} else if i := strings.IndexByte(hostinfo, ':'); i >= 0 {
		host, port = hostinfo[:i], hostinfo[i+1:]
	} else {
		host = hostinfo
	}
	p.Host = strings.ToLower(host)
	if port != "" {
		n := 0
		for i := 0; i < len(port); i++ {
			if !digit(port[i]) || n > 65535 {
				return p, false
			}
			n = n*10 + int(port[i]-'0')
		}
		if n > 65535 {
			return p, false
		}
		p.Port = n
	}
	return p, true
}

// DownloadAddress is the full address of a download and whether it is on the license server; BAD_LINK otherwise.
func DownloadAddress(serverURL string, url any) (string, bool, error) {
	if s, ok := url.(string); ok && reOwnPath.MatchString(s) {
		return serverURL + s, true, nil
	}
	a, err := ExternalAddress(serverURL, url)
	return a, false, err
}

// ExternalAddress: https:// anywhere; http:// only on this computer, while the license server is on this computer too.
func ExternalAddress(serverURL string, url any) (string, error) {
	s, ok := url.(string)
	if !ok || len(s) > 4096 || !rePrintable.MatchString(s) || strings.Contains(s, `\`) {
		return "", upd("BAD_LINK")
	}
	parts, ok1 := SplitURL(s)
	server, ok2 := SplitURL(serverURL)
	if !ok1 || !ok2 {
		return "", upd("BAD_LINK")
	}
	local := parts.Scheme == "http" && server.Scheme == "http" && IsLocal(parts.Host) && IsLocal(server.Host)
	if !(parts.Scheme == "https" || local) || parts.Host == "" || strings.Contains(parts.Netloc, "@") || parts.Port == 0 {
		return "", upd("BAD_LINK")
	}
	return s, nil
}

// FileProblem is "" when the file on the disk has the signed size and SHA-256, otherwise WRONG_SIZE or WRONG_HASH.
// It reads the file from the disk, not what was sent.
func FileProblem(path string, size int64, sha string) string {
	f, err := os.Open(path)
	if err != nil {
		return "WRONG_SIZE"
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	if err != nil || n != size {
		return "WRONG_SIZE"
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		return "WRONG_HASH"
	}
	return ""
}
