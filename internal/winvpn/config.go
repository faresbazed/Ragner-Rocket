// Package winvpn routes Windows VPN traffic to Ragnar-Rocket's local SOCKS listener.
package winvpn

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// Only engine bootstrap names use direct resolution. Windows' DNS Client
// service may issue these requests on behalf of another process, so a
// process rule by itself cannot prevent a DNS -> SOCKS -> DNS loop.
func hostname(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if strings.HasPrefix(endpoint, "vmess://") {
		encoded, _, _ := strings.Cut(strings.TrimPrefix(endpoint, "vmess://"), "#")
		encoded = strings.TrimRight(encoded, "=")
		endpoint = ""
		var vmess struct {
			Address string `json:"add"`
		}
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			data, err := enc.DecodeString(encoded)
			if err == nil && json.Unmarshal(data, &vmess) == nil {
				endpoint = vmess.Address
				break
			}
		}
	}
	if strings.Contains(endpoint, "://") {
		u, err := url.Parse(endpoint)
		if err != nil {
			return ""
		}
		endpoint = u.Hostname()
	} else if name, _, err := net.SplitHostPort(endpoint); err == nil {
		endpoint = name
	}
	endpoint = strings.ToLower(strings.TrimSuffix(strings.Trim(endpoint, "[]"), "."))
	if net.ParseIP(endpoint) != nil || strings.ContainsAny(endpoint, "/\\@?#: \t\r\n") {
		return ""
	}
	return endpoint
}

type object = map[string]any

// splitResolvers accepts the comma- or newline-separated resolver list the
// profile field allows.
func splitResolvers(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
}

func settings(executable, dir string, socksPort int, mode, resolver string, allowUDP bool, upstream ...string) ([]byte, error) {
	if socksPort < 1 || socksPort > 65535 {
		return nil, errors.New("invalid internal bridge port")
	}
	programs := []string{executable}
	if strings.Contains(mode, "xray") {
		programs = append(programs, filepath.Join(dir, "xray.exe"))
	}
	// With either DNS transport the SSH or SOCKS server resolves the
	// inner proxy and Xray names. Only the resolver is a local dependency.
	if strings.HasPrefix(mode, "slowdns") {
		programs = append(programs, filepath.Join(dir, "dnstt-client.exe"))
		upstream = splitResolvers(resolver)
	}
	if strings.HasPrefix(mode, "slipstream") {
		programs = append(programs, filepath.Join(dir, "slipstream-client.exe"))
		upstream = splitResolvers(resolver)
	}
	// Windows image names can differ in case from the launch path. Anchor and
	// quote every component so an unrelated copy of an engine stays in the VPN.
	for i, path := range programs {
		programs[i] = "(?i)^" + regexp.QuoteMeta(path) + "$"
	}
	// Loopback never enters the tunnel: the dashboard's control API, the
	// internal SOCKS5 bridge and other local services live on 127.0.0.1/::1.
	// Windows strict_route (WFP filters plus default routes) otherwise breaks
	// connections to localhost as soon as the TUN adapter comes up.
	loopback := []string{"127.0.0.0/8", "::1/128"}
	// The direct rules must precede DNS interception: a transport can itself
	// send tunnel packets to a recursive resolver on UDP port 53.
	rules := []object{
		{"ip_cidr": loopback, "action": "route", "outbound": "transport"},
		{"process_path_regex": programs, "action": "route", "outbound": "transport"},
		// Reject DoT and DoQ even within the virtual DNS range. Match port
		// and destination separately so hardcoded resolvers also use DoH.
		{"port": 853, "action": "reject"},
		{"port": 53, "action": "hijack-dns"},
		{"ip_cidr": "198.19.0.0/16", "action": "hijack-dns"},
	}
	// SOCKS5 supports both networks by default using UDP ASSOCIATE.
	rocket := object{"tag": "rocket", "type": "socks", "server": "127.0.0.1", "server_port": socksPort, "version": "5"}
	if !allowUDP {
		rules = append(rules, object{"network": "udp", "action": "reject"})
		rocket["network"] = "tcp"
	}
	doh := object{"type": "https", "tag": "tunneled", "server": "1.1.1.1", "tls": object{"enabled": true, "server_name": "cloudflare-dns.com"}, "detour": "rocket"}
	servers := []object{doh}
	dns := object{"final": "tunneled"}
	var domains []string
	for _, s := range upstream {
		if name := hostname(s); name != "" {
			domains = append(domains, name)
		}
	}
	if len(domains) > 0 {
		// HTTPS servers use a direct dialer by default. A detour to an empty
		// direct outbound passes 'check' but sing-box rejects it at startup.
		servers = append(servers, object{"type": "https", "tag": "bootstrap", "server": "1.1.1.1", "tls": object{"enabled": true, "server_name": "cloudflare-dns.com"}})
		dns["rules"] = []object{{"domain": domains, "action": "route", "server": "bootstrap"}}
	}
	dns["servers"] = servers
	return json.Marshal(object{
		"log": object{"level": "info", "timestamp": false},
		"dns": dns,
		// Only IPv4 is assigned to the adapter. With no IPv6 address there is no
		// IPv6 default route, so apps get "network unreachable" at once and fall
		// back to IPv4 instead of stalling on an IPv6 connection the tunnel
		// cannot carry. MTU 1368 leaves room for SSH/KCP headers inside the DNS
		// tunnel without fragmenting every packet.
		"inbounds":  []object{{"type": "tun", "interface_name": "Ragnar-Rocket", "address": []string{"172.29.233.1/30"}, "mtu": 1368, "stack": "gvisor", "auto_route": true, "strict_route": true, "route_exclude_address": loopback}},
		"outbounds": []object{rocket, {"tag": "transport", "type": "direct"}},
		"route":     object{"auto_detect_interface": true, "find_process": true, "default_domain_resolver": "tunneled", "rules": rules, "final": "rocket"},
	})
}
