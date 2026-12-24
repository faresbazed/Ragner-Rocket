package engine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type dict = map[string]any

// peer is one parsed Xray share link, ready to become an outbound.
type peer struct {
	protocol, host, network, wsHost, path, sni string
	port                                       int
	secure, reality                            bool
	fp, flow, service, header, seed            string
	pubkey, shortID, spiderX                   string
	xhttpMode                                  string
	alpn                                       []string
	multi, udp                                 bool
	ed                                         int
	settings                                   dict
	headers                                    http.Header
}

const maxLink = 65536

var badLink = errors.New("enter a valid VLESS, VMess, Trojan, Shadowsocks, SOCKS or HTTP share link")

func decode64(s string) ([]byte, error) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "="))
	return base64.RawStdEncoding.DecodeString(s)
}

// truthy reads the several spellings share links use for a boolean flag.
func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseLink(link string) (peer, error) {
	link = strings.TrimSpace(link)
	if len(link) > maxLink {
		return peer{}, badLink
	}
	if encoded, ok := strings.CutPrefix(link, "vmess://"); ok {
		return parseVMess(encoded)
	}
	u, err := url.Parse(link)
	if err != nil || u.User == nil || u.User.Username() == "" {
		return peer{}, badLink
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return peer{}, badLink
	}
	p := peer{protocol: strings.ToLower(u.Scheme), host: u.Hostname(), network: q.Get("type")}
	p.port, err = strconv.Atoi(u.Port())
	if err != nil {
		return peer{}, badLink
	}
	p.sni, p.wsHost, p.path = q.Get("sni"), q.Get("host"), q.Get("path")
	p.fp, p.flow = q.Get("fp"), q.Get("flow")
	p.service, p.multi = q.Get("serviceName"), truthy(q.Get("mode")) || q.Get("mode") == "multi"
	p.header, p.seed = q.Get("headerType"), q.Get("seed")
	p.pubkey, p.shortID, p.spiderX = q.Get("pbk"), q.Get("sid"), q.Get("spx")
	p.xhttpMode = q.Get("mode")
	p.alpn = splitList(q.Get("alpn"))
	if ed, err := strconv.Atoi(q.Get("ed")); err == nil && ed >= 0 && ed <= 65535 {
		p.ed = ed
	}
	// Share links carry the flow twice under different names.
	if p.flow == "" {
		p.flow = q.Get("flow")
	}
	if p.flow == "none" {
		p.flow = ""
	}
	security := strings.ToLower(q.Get("security"))
	if security == "" && p.protocol == "trojan" {
		security = "tls"
	}
	switch security {
	case "", "none":
	case "tls":
		p.secure = true
	case "reality":
		p.secure, p.reality = true, true
	default:
		return peer{}, errors.New("use an Xray link with security=none, tls or reality")
	}
	if q.Has("allowInsecure") || q.Has("insecure") {
		// Xray removed the option in v25; a self-signed server cannot be
		// accepted silently, so say what to do instead of failing later.
		return peer{}, errors.New("this link sets allowInsecure, which Xray no longer supports; use a valid certificate or reality")
	}
	// Some generators double-encode the leading slash (path=%252Froute).
	// ParseQuery removes one layer, leaving %2Froute, which Xray would send as
	// a different WebSocket path.
	if strings.HasPrefix(strings.ToLower(p.path), "%2f") {
		if decoded, err := url.PathUnescape(p.path); err == nil && strings.HasPrefix(decoded, "/") {
			p.path = decoded
		}
	}
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	switch p.protocol {
	case "vless":
		encryption := q.Get("encryption")
		if encryption == "" {
			encryption = "none"
		}
		if encryption != "none" && !validEncryption(encryption) {
			return peer{}, errors.New("the VLESS encryption value in this link is not valid")
		}
		p.settings = dict{"id": user, "encryption": encryption, "flow": p.flow}
	case "vmess":
		return peer{}, badLink
	case "trojan":
		if hasPass {
			return peer{}, badLink
		}
		p.settings = dict{"password": user}
	case "ss":
		method, password, err := shadowsocksCredentials(user)
		if err != nil {
			return peer{}, err
		}
		p.protocol = "shadowsocks"
		p.settings = dict{"method": method, "password": password}
		if plugin := q.Get("plugin"); plugin != "" {
			name, opts, err := shadowsocksPlugin(plugin)
			if err != nil {
				return peer{}, err
			}
			p.settings["plugin"], p.settings["pluginOpts"] = name, opts
		}
	case "socks":
		servers := []dict{{"address": p.host, "port": p.port}}
		if hasPass {
			servers[0]["users"] = []dict{{"user": user, "pass": pass}}
		}
		p.settings = dict{"servers": servers}
	case "http":
		servers := []dict{{"address": p.host, "port": p.port}}
		if hasPass {
			servers[0]["users"] = []dict{{"user": user, "pass": pass}}
		}
		p.settings = dict{"servers": servers}
	default:
		return peer{}, badLink
	}
	if err := p.normalize(); err != nil {
		return peer{}, err
	}
	return p, nil
}

// parseVMess reads the base64 JSON object that vmess:// links carry.
func parseVMess(encoded string) (peer, error) {
	encoded, _, _ = strings.Cut(encoded, "#")
	raw, err := decode64(encoded)
	if err != nil {
		return peer{}, badLink
	}
	var v struct {
		Add, ID, Scy, Net, Host, Path, TLS, SNI, Alpn, Fp, Type string
		Port, Aid                                               string
	}
	if json.Unmarshal(raw, &v) != nil || v.ID == "" || (v.Aid != "" && v.Aid != "0") {
		return peer{}, badLink
	}
	p := peer{protocol: "vmess", host: v.Add, network: v.Net, wsHost: v.Host, path: v.Path, sni: v.SNI, header: v.Type, fp: v.Fp}
	p.port, err = strconv.Atoi(strings.TrimSpace(v.Port))
	if err != nil {
		return peer{}, badLink
	}
	p.alpn = splitList(v.Alpn)
	if p.network == "grpc" {
		// vmess stores the gRPC service name in the path field.
		p.service, p.path = v.Path, ""
	}
	if v.Scy == "" {
		v.Scy = "auto"
	}
	switch strings.ToLower(v.TLS) {
	case "", "none":
	case "tls":
		p.secure = true
	case "reality":
		p.secure, p.reality = true, true
	default:
		return peer{}, badLink
	}
	p.settings = dict{"id": v.ID, "security": v.Scy}
	if err := p.normalize(); err != nil {
		return peer{}, err
	}
	return p, nil
}

// shadowsocksCredentials accepts SIP002 base64 and plain method:password, and
// keeps a 2022 password's own colons intact.
func shadowsocksCredentials(user string) (string, string, error) {
	text := user
	if decoded, err := decode64(user); err == nil {
		text = string(decoded)
	}
	method, password, ok := strings.Cut(text, ":")
	if !ok || method == "" || password == "" || len(method) > 64 || len(password) > 512 {
		return "", "", errors.New("enter a Shadowsocks method and password, such as ss://base64(method:password)@host:port")
	}
	return method, password, nil
}

// shadowsocksPlugin validates the SIP003 plugin name and passes its options on.
func shadowsocksPlugin(value string) (string, string, error) {
	name, opts, _ := strings.Cut(value, ";")
	switch name {
	case "v2ray-plugin", "obfs-local", "simple-obfs":
	default:
		return "", "", errors.New("only the v2ray-plugin and obfs-local Shadowsocks plugins are supported")
	}
	return name, opts, nil
}

func validEncryption(s string) bool {
	if len(s) > 512 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".=_-+/", c)) {
			return false
		}
	}
	return true
}

// normalize validates the parsed link and fills the transport defaults.
func (p *peer) normalize() error {
	switch p.network {
	case "", "raw", "tcp":
		p.network = "tcp"
	case "ws", "httpupgrade", "grpc", "xhttp", "splithttp":
	case "h2", "quic":
		// Xray removed both transports; XHTTP carries the same shapes now.
		return errors.New("Xray removed the " + strings.ToUpper(p.network) + " transport; use an XHTTP (type=xhttp) link instead")
	case "kcp":
		p.udp = true
	default:
		return errors.New("use a TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP or KCP Xray link")
	}
	if p.reality {
		switch p.network {
		case "tcp", "grpc", "xhttp", "splithttp":
		default:
			return errors.New("REALITY only works with a TCP, gRPC or XHTTP link")
		}
		if p.pubkey == "" {
			return errors.New("this reality link is missing its public key (pbk)")
		}
	}
	if p.flow != "" && !(p.flow == "xtls-rprx-vision" && p.secure && p.network == "tcp") {
		return errors.New("flow " + p.flow + " needs a TCP link with TLS or reality")
	}
	if p.network == "ws" && p.header != "" && p.header != "none" {
		return errors.New("a WebSocket link cannot also carry a TCP header")
	}
	if p.header != "" && p.header != "none" && p.header != "http" && p.network != "kcp" {
		return errors.New("only the http TCP header is supported")
	}
	if p.wsHost == "" {
		p.wsHost = p.host
	}
	if p.sni == "" {
		p.sni = p.host
	}
	if p.path == "" {
		p.path = "/"
	}
	if p.network == "grpc" {
		if p.service == "" {
			p.service = p.path
		}
		if p.service == "/" {
			p.service = ""
		}
		if len(p.service) > 256 || strings.ContainsAny(p.service, "\r\n") {
			return errors.New("the gRPC service name in this link is not valid")
		}
	}
	if p.network == "xhttp" || p.network == "splithttp" {
		switch p.xhttpMode {
		case "", "auto", "packet-up", "stream-up", "stream-one":
		default:
			return errors.New("the XHTTP mode in this link is not valid")
		}
	}
	if p.network == "kcp" && p.header != "" && p.header != "none" && p.header != "srtp" && p.header != "utp" && p.header != "wechat-video" && p.header != "dtls" && p.header != "wireguard" {
		return errors.New("the KCP header type in this link is not valid")
	}
	if !validHost(p.host) || !validPort(p.port) || !validHost(p.wsHost) || !validHost(p.sni) || !strings.HasPrefix(p.path, "/") || strings.ContainsAny(p.path, "\r\n") {
		return badLink
	}
	for _, a := range p.alpn {
		if len(a) > 32 || strings.ContainsAny(a, "\r\n ,") {
			return errors.New("the ALPN list in this link is not valid")
		}
	}
	if p.fp != "" && !validFingerprint(p.fp) {
		return errors.New("the uTLS fingerprint in this link is not one Xray supports")
	}
	if p.reality && (len(p.pubkey) > 128 || len(p.shortID) > 32 || len(p.spiderX) > 512) {
		return errors.New("the reality parameters in this link are too long")
	}
	return nil
}

func validFingerprint(s string) bool {
	switch strings.ToLower(s) {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized", "randomizednoalpn", "unsafe":
		return true
	}
	return false
}

// stream builds the streamSettings block for this link's transport.
func (p peer) stream() dict {
	s := dict{"network": p.network, "security": "none"}
	switch {
	case p.reality:
		r := dict{"serverName": p.sni, "publicKey": p.pubkey, "shortId": p.shortID, "fingerprint": p.fp}
		if r["fingerprint"] == "" {
			r["fingerprint"] = "chrome"
		}
		if p.spiderX != "" {
			r["spiderX"] = p.spiderX
		}
		s["security"] = "reality"
		s["realitySettings"] = r
	case p.secure:
		tls := dict{"serverName": p.sni}
		if len(p.alpn) > 0 {
			tls["alpn"] = p.alpn
		} else if p.network == "ws" {
			tls["alpn"] = []string{"http/1.1"}
		}
		if p.fp != "" {
			tls["fingerprint"] = p.fp
		}
		s["security"] = "tls"
		s["tlsSettings"] = tls
	}
	switch p.network {
	case "ws":
		headers := map[string]string{}
		for k, v := range p.headers {
			headers[k] = v[0]
		}
		ws := dict{"path": p.path, "host": p.wsHost, "headers": headers}
		if p.ed > 0 {
			ws["maxEarlyData"] = p.ed
			ws["earlyDataHeaderName"] = "Sec-WebSocket-Protocol"
		}
		s["wsSettings"] = ws
	case "httpupgrade":
		s["httpupgradeSettings"] = dict{"path": p.path, "host": p.wsHost}
	case "grpc":
		s["grpcSettings"] = dict{"serviceName": p.service, "multiMode": p.multi}
	case "xhttp", "splithttp":
		x := dict{"path": p.path, "host": p.wsHost}
		if p.xhttpMode != "" {
			x["mode"] = p.xhttpMode
		}
		if len(p.headers) > 0 {
			headers := map[string]string{}
			for k, v := range p.headers {
				headers[k] = v[0]
			}
			x["headers"] = headers
		}
		if p.network == "xhttp" {
			s["xhttpSettings"] = x
		} else {
			s["splithttpSettings"] = x
		}
	case "kcp":
		header := dict{"type": "none"}
		if p.header != "" {
			header["type"] = p.header
		}
		s["kcpSettings"] = dict{"mtu": 1350, "tti": 50, "uplinkCapacity": 5, "downlinkCapacity": 20, "congestion": false, "readBufferSize": 2, "writeBufferSize": 2, "header": header, "seed": p.seed}
	case "tcp":
		if p.header == "http" {
			s["tcpSettings"] = dict{"header": dict{"type": "http", "request": dict{"path": []string{p.path}, "headers": dict{"Host": []string{p.wsHost}}}}}
		}
	}
	return s
}

// config builds the Xray outbound that sends this link's traffic to target.
// target is the local relay for chained profiles, or the server itself when the
// transport needs UDP and cannot cross the TCP relay.
func (p peer) config(port int, target string) []byte {
	host, portText, err := net.SplitHostPort(target)
	remote := 0
	if err == nil {
		remote, _ = strconv.Atoi(portText)
	}
	settings := dict{"address": host, "port": remote}
	for k, v := range p.settings {
		settings[k] = v
	}
	out := dict{"protocol": p.protocol, "settings": settings, "streamSettings": p.stream()}
	c := dict{"log": dict{"loglevel": "none"}, "inbounds": []dict{{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": dict{"auth": "noauth", "udp": false}}}, "outbounds": []dict{out}}
	b, _ := json.Marshal(c)
	return b
}
