package lab

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

const maxFetch = 1 << 20

func vulnFetch(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(r.FormValue("url")) // BUG: any URL, no timeout, follows redirects
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(w, resp.Body)
}

// Ranges that IsPrivate and friends do not cover. This is a denylist, so an
// allowlist of known hosts is still better whenever your feature permits it.
var blockedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can embed private IPv4
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"), // 6to4
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

func (l *Lab) safeFetch(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.FormValue("url"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		fail(w, http.StatusBadRequest, "invalid URL")
		return
	}
	resp, err := l.fetchClient().Get(u.String())
	if err != nil {
		fail(w, http.StatusBadGateway, "could not fetch URL") // no internal details
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxFetch))
}

// FIX: the check runs on the real IP at connect time. That covers DNS names
// pointing inside, DNS rebinding, and every redirect hop.
func (l *Lab) fetchClient() *http.Client {
	d := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !l.allowIP(ap.Addr()) {
				return errors.New("destination not allowed")
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: 5 * time.Second,
		// Proxy is nil on purpose: a proxy would hide the real destination IP.
		Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}
