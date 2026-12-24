package engine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type dict = map[string]any
type peer struct {
	protocol, host, network, wsHost, path, sni string
	port                                       int
	secure                                     bool
	settings                                   dict
	headers                                    http.Header
}

func decode64(s string) ([]byte, error) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "="))
	return base64.RawStdEncoding.DecodeString(s)
}
func parseLink(link string) (peer, error) {
	var p peer
	bad := errors.New("enter a valid VLESS, VMess, Trojan or Shadowsocks TCP/WS share link")
	link = strings.TrimSpace(link)
	if len(link) > 65536 {
		return p, bad
	}
	var security string
	if encoded, ok := strings.CutPrefix(link, "vmess://"); ok {
		encoded, _, _ = strings.Cut(encoded, "#")
		raw, e := decode64(encoded)
		var v struct {
			Add, ID, Scy, Net, Host, Path, TLS, SNI string
			Port, Aid                               json.Number
		}
		if e != nil || json.Unmarshal(raw, &v) != nil || v.ID == "" || v.Aid != "" && v.Aid != "0" {
			return p, bad
		}
		p.protocol = "vmess"
		p.host = v.Add
		p.port, _ = strconv.Atoi(string(v.Port))
		security = v.TLS
		p.wsHost = v.Host
		p.sni = v.SNI
		p.path = v.Path
		p.network = v.Net
		if v.Scy == "" {
			v.Scy = "auto"
		}
		p.settings = dict{"id": v.ID, "security": v.Scy}
	} else {
		u, e := url.Parse(link)
		if e != nil || u.User == nil || u.User.Username() == "" {
			return p, bad
		}
		if _, ok := u.User.Password(); ok {
			return p, bad
		}
		p.protocol = u.Scheme
		p.host = u.Hostname()
		p.port, _ = strconv.Atoi(u.Port())
		q, e := url.ParseQuery(u.RawQuery)
		if e != nil {
			return p, bad
		}
		p.network = q.Get("type")
		security = q.Get("security")
		p.wsHost = q.Get("host")
		p.sni = q.Get("sni")
		p.path = q.Get("path")
		// Some share-link generators encode the leading slash twice
		// (path=%252Froute). ParseQuery removes one layer, leaving %2Froute,
		// which Xray would send as a different WebSocket path. Decode that
		// leading slash once so both single and double encoded links work.
		if strings.HasPrefix(strings.ToLower(p.path), "%2f") {
			if decoded, err := url.PathUnescape(p.path); err == nil && strings.HasPrefix(decoded, "/") {
				p.path = decoded
			}
		}
		if q.Has("plugin") || q.Has("pbk") || q.Has("insecure") || q.Has("allowInsecure") {
			return p, bad
		}
		user := u.User.Username()
		switch p.protocol {
		case "vless":
			if q.Get("encryption") != "" && q.Get("encryption") != "none" {
				return p, bad
			}
			flow := q.Get("flow")
			if flow == "none" {
				flow = ""
			}
			if flow != "" && !(flow == "xtls-rprx-vision" && security == "tls" && p.network != "ws") {
				return p, bad
			}
			p.settings = dict{"id": user, "encryption": "none", "flow": flow}
		case "trojan":
			if security == "" {
				security = "tls"
			}
			p.settings = dict{"password": user}
		case "ss":
			b, e := decode64(user)
			method, pass, ok := strings.Cut(string(b), ":")
			if e != nil || !ok || method == "" || pass == "" {
				return p, bad
			}
			p.protocol = "shadowsocks"
			p.settings = dict{"method": method, "password": pass}
		default:
			return p, bad
		}
	}
	if p.network == "" || p.network == "raw" {
		p.network = "tcp"
	}
	if p.network != "tcp" && p.network != "ws" {
		return p, errors.New("use a TCP or WebSocket Xray link; UDP transports cannot use a TCP relay")
	}
	if security != "" && security != "none" && security != "tls" {
		return p, errors.New("use an Xray link with TLS or security=none")
	}
	p.secure = security == "tls"
	if p.wsHost == "" {
		p.wsHost = p.host
	}
	if p.sni == "" {
		p.sni = p.host
	}
	if p.path == "" {
		p.path = "/"
	}
	if !validHost(p.host) || !validPort(p.port) || !validHost(p.wsHost) || !validHost(p.sni) || !strings.HasPrefix(p.path, "/") || strings.ContainsAny(p.path, "\r\n") {
		return p, bad
	}
	return p, nil
}

func (p peer) config(port, relay int) []byte {
	settings := dict{"address": "127.0.0.1", "port": relay}
	for k, v := range p.settings {
		settings[k] = v
	}
	stream := dict{"network": p.network, "security": "none"}
	if p.secure {
		tls := dict{"serverName": p.sni}
		if p.network == "ws" {
			tls["alpn"] = []string{"http/1.1"}
		}
		stream["security"] = "tls"
		stream["tlsSettings"] = tls
	}
	if p.network == "ws" {
		headers := map[string]string{}
		for k, v := range p.headers {
			headers[k] = v[0]
		}
		stream["wsSettings"] = dict{"path": p.path, "host": p.wsHost, "headers": headers}
	}
	c := dict{"log": dict{"loglevel": "none"}, "inbounds": []dict{{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": dict{"auth": "noauth", "udp": false}}}, "outbounds": []dict{{"protocol": p.protocol, "settings": settings, "streamSettings": stream}}}
	b, _ := json.Marshal(c)
	return b
}
