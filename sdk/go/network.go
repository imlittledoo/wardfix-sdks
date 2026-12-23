package wardfix

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
)

const (
	smallAnswer = 4 * 1024 * 1024   // bytes of an ordinary answer
	largeAnswer = 700 * 1024 * 1024 // an answer that carries a payload
	stall       = 30 * time.Second  // a download may bring nothing this long
	slowest     = 16 * 1024         // bytes a second a download must reach on average, after 10 minutes of grace
	block       = 64 * 1024
)

func hostOf(u *url.URL) string { return u.Hostname() }

// newHTTP builds the two HTTP clients: one for calls, one for downloads (which may wait longer for the first byte).
// Neither follows redirects nor keeps cookies; both trust the system's certificates plus caFile.
func newHTTP(timeout time.Duration, proxy, caFile string) (*http.Client, *http.Client, error) {
	var roots *x509.CertPool
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, nil, &SDKError{"CAFile is not a readable file with certificates"}
		}
		roots, err = x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, nil, &SDKError{"CAFile is not a readable file with certificates"}
		}
	}
	var proxyFunc func(*http.Request) (*url.URL, error)
	switch proxy {
	case "":
		proxyFunc = http.ProxyFromEnvironment
	case "direct", "none":
	default:
		u, err := url.Parse(proxy)
		if err != nil || u.Host == "" {
			return nil, nil, &SDKError{"Proxy must be a URL, \"\" or \"direct\""}
		}
		proxyFunc = http.ProxyURL(u)
	}
	pick := func(r *http.Request) (*url.URL, error) {
		if proxyFunc == nil || core.IsLocal(hostOf(r.URL)) { // this computer is never reached through a proxy
			return nil, nil
		}
		return proxyFunc(r)
	}
	build := func(headerWait time.Duration) *http.Client {
		dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		tr := &http.Transport{
			Proxy:                 pick,
			DialContext:           dialer.DialContext,
			TLSClientConfig:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: headerWait,
			DisableCompression:    true,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
		}
		return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	return build(timeout), build(stall), nil
}

// netError never passes on the text of the HTTP library: it often holds the full address.
func netError(err error) *NetworkError {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
		return &NetworkError{Message: "Timeout"}
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return &NetworkError{Message: "the answer was cut short"}
	}
	return &NetworkError{Message: "ConnectionError"}
}

type reply struct {
	status int
	body   []byte
}

// post sends one request and reads the whole answer, within `total` for everything including the name lookup.
func (c *Client) post(path string, data []byte, contentType string, limit int64, total time.Duration) (*reply, error) {
	if total <= 0 {
		total = 3 * c.timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), total)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.server+path, bytes.NewReader(data))
	if err != nil {
		return nil, &NetworkError{Message: "ConnectionError"}
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return nil, netError(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, netError(err)
	}
	if int64(len(body)) > limit {
		return nil, &NetworkError{Message: "the answer is too large"}
	}
	if resp.ContentLength >= 0 && int64(len(body)) < resp.ContentLength {
		return nil, &NetworkError{Message: "the answer was cut short"}
	}
	return &reply{resp.StatusCode, body}, nil
}

func httpStatus(what string, status int) *NetworkError {
	return &NetworkError{Message: what + " failed with HTTP " + strconv.Itoa(status)}
}
