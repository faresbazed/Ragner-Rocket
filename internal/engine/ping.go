package engine

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"golang.org/x/crypto/ssh"
)

type resolver struct{ flag, address string }

func (r resolver) display() string {
	if r.flag == "-doh" {
		u, _ := url.Parse(r.address)
		return "https://" + u.Host
	}
	if r.flag == "-dot" {
		return "tls://" + r.address
	}
	return r.address
}
func parseResolvers(raw string, slow bool) ([]resolver, error) {
	// Resolvers may be separated by commas or newlines.
	raw = strings.NewReplacer("\r\n", ",", "\n", ",", "\r", ",").Replace(raw)
	parts := strings.Split(raw, ",")
	if len(parts) > 32 {
		return nil, errors.New("enter up to 32 resolvers")
	}
	out := make([]resolver, 0, len(parts))
	for i, item := range parts {
		v := strings.TrimSpace(item)
		flag := "-udp"
		if slow && strings.HasPrefix(v, "tls://") {
			u, err := url.Parse(v)
			if err != nil || u.User != nil || strings.ContainsAny(strings.TrimPrefix(v, "tls://"), "/?#%") || !validHost(u.Hostname()) || strings.HasSuffix(u.Host, ":") || (u.Port() != "" && !validEndpoint(u.Host)) {
				return nil, fmt.Errorf("resolver %d: use tls://hostname or tls://hostname:port", i+1)
			}
			port := u.Port()
			if port == "" {
				port = "853"
			}
			flag, v = "-dot", net.JoinHostPort(u.Hostname(), port)
		} else if slow && strings.HasPrefix(v, "https://") {
			u, err := url.Parse(v)
			if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || !validHost(u.Hostname()) || strings.HasSuffix(u.Host, ":") || u.Port() != "" && !validEndpoint(u.Host) {
				return nil, fmt.Errorf("invalid HTTPS resolver %d", i+1)
			}
			flag = "-doh"
		} else {
			if validHost(v) {
				v = net.JoinHostPort(v, "53")
			}
			if !validEndpoint(v) {
				return nil, fmt.Errorf("resolver %d: enter an IP or hostname with optional port", i+1)
			}
		}
		out = append(out, resolver{flag, v})
	}
	return out, nil
}

type probe func(context.Context) error

func timedProbe(parent context.Context, limit time.Duration, f probe) (int64, error) {
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	start := time.Now()
	if err := f(ctx); err != nil {
		return -1, err
	}
	if err := ctx.Err(); err != nil {
		return -1, err
	}
	return max(1, time.Since(start).Milliseconds()), nil
}

func socksProbe(endpoint string) probe {
	return func(ctx context.Context) error {
		c, err := aggregate.Direct(ctx, endpoint)
		if err != nil {
			return err
		}
		defer c.Close()
		defer context.AfterFunc(ctx, func() { c.Close() })()
		return aggregate.Negotiate(c, "", "")
	}
}

// A negative reply to an unsupported keepalive is still a round trip.
// SendRequest cannot be cancelled; keep at most one outstanding per lane.
func (r *laneRun) sshProbe(client *ssh.Client) probe {
	var pending chan error
	return func(ctx context.Context) error {
		if pending != nil {
			// A delayed response to an earlier timed-out probe is not a new
			// latency sample. Drain it before timing a fresh round trip.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case err := <-pending:
				pending = nil
				if err != nil {
					return err
				}
			}
		}
		done := make(chan error, 1)
		r.wg.Go(func() { _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); done <- err })
		select {
		case <-ctx.Done():
			pending = done
			return ctx.Err()
		case err := <-done:
			return err
		}
	}
}

func xrayProbe(dial aggregate.Dial) probe {
	return func(ctx context.Context) error {
		c, err := dial(ctx, "connectivitycheck.gstatic.com:80")
		if err != nil {
			return err
		}
		defer c.Close()
		defer context.AfterFunc(ctx, func() { c.Close() })()
		if _, err = io.WriteString(c, "HEAD /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n"); err != nil {
			return err
		}
		line, err := bufio.NewReader(io.LimitReader(c, 1024)).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "HTTP/") {
			return errors.New("no HTTP response through Xray")
		}
		return nil
	}
}

// PingProfile measures the first configured hop without authenticating,
// creating a second VPN, or resolving hosts behind the tunnel on this device.
func PingProfile(ctx context.Context, p Profile) (int64, error) {
	target := ""
	invalid := errors.New("no valid first hop to ping")
	switch p.Mode {
	case "slowdns", "slowdns-xray", "slipstream", "slipstream-ssh", "slipstream-xray":
		list, err := parseResolvers(p.Resolver, strings.HasPrefix(p.Mode, "slowdns"))
		if err != nil {
			return -1, invalid
		}
		first := list[0]
		if first.flag == "-udp" {
			return timedProbe(ctx, 4*time.Second, dnsProbe(first.address))
		}
		if first.flag == "-dot" {
			target = first.address
			break
		}
		u, _ := url.Parse(first.address)
		target = u.Host
		if u.Port() == "" {
			target = net.JoinHostPort(u.Hostname(), "443")
		}
	case "ssh", "tls", "ws", "xray":
		if p.Proxy != "" {
			u, err := url.Parse(p.Proxy)
			if err != nil || !(u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "socks5") {
				return -1, invalid
			}
			target = u.Host
		} else if p.Mode == "xray" {
			peer, err := p.peerFor()
			if err != nil || peer.udp {
				return -1, invalid
			}
			target = net.JoinHostPort(peer.host, strconv.Itoa(peer.port))
		} else {
			target = net.JoinHostPort(p.Host, strconv.Itoa(p.SSHPort))
		}
	default:
		return -1, invalid
	}
	if !validEndpoint(target) {
		return -1, invalid
	}
	return timedProbe(ctx, 4*time.Second, func(ctx context.Context) error {
		c, err := aggregate.Direct(ctx, target)
		if err == nil {
			c.Close()
		}
		return err
	})
}
func dnsProbe(address string) probe {
	return func(ctx context.Context) error {
		c, err := (&net.Dialer{}).DialContext(ctx, "udp", address)
		if err != nil {
			return err
		}
		defer c.Close()
		defer context.AfterFunc(ctx, func() { c.Close() })()
		// A root NS query; no profile data or browsing destination goes on wire.
		question := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
		rand.Read(question[:2])
		if _, err = c.Write(question); err != nil {
			return err
		}
		var answer [512]byte
		n, err := c.Read(answer[:])
		if err != nil {
			return err
		}
		if n < 12 || answer[0] != question[0] || answer[1] != question[1] || answer[2]&0x80 == 0 {
			return errors.New("invalid DNS reply")
		}
		return nil
	}
}
