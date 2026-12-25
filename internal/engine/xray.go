package engine

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type dict = map[string]any

// peer is one parsed Xray share link, ready to become an outbound.
type peer struct {
	protocol, host, network, wsHost, path, sni string
	port                                       int
	secure, reality                            bool
	fp, flow, service, header, seed, name      string
	pubkey, shortID, spiderX                   string
	authority, xhttpMode, extra                string
	alpn                                       []string
	multi, udp                                 bool
	tfo, http2                                 bool
	ech, fragment                              string
	ed                                         int
	settings                                   dict
	headers                                    http.Header
	// A profile may ask to trust the certificate the server presents, which
	// Xray now expresses as a pinned certificate rather than allowInsecure.
	insecure   bool
	pinned     string
	verifyName string
	mux        int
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
	p, err := parseLinkFields(link)
	if err != nil {
		return p, err
	}
	if err := p.normalize(); err != nil {
		return peer{}, err
	}
	return p, nil
}

// parseLinkFields reads a share link into fields without validating the
// transport, so the editor can show and correct an imported configuration
// whose transport is unsupported. normalize is still required before use.
func parseLinkFields(link string) (peer, error) {
	link = strings.TrimSpace(link)
	if len(link) > maxLink {
		return peer{}, badLink
	}
	if encoded, ok := strings.CutPrefix(link, "vmess://"); ok {
		return parseVMess(encoded)
	}
	u, err := url.Parse(link)
	if err != nil || (u.User == nil && u.Scheme != "socks" && u.Scheme != "http") || (u.User != nil && u.User.Username() == "") {
		return peer{}, badLink
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return peer{}, badLink
	}
	p := peer{protocol: strings.ToLower(u.Scheme), host: u.Hostname(), network: q.Get("type"), name: strings.TrimSpace(u.Fragment)}
	p.port, err = strconv.Atoi(u.Port())
	if err != nil {
		return peer{}, badLink
	}
	p.sni, p.wsHost, p.path = q.Get("sni"), q.Get("host"), q.Get("path")
	p.fp, p.flow = q.Get("fp"), q.Get("flow")
	p.service = q.Get("serviceName")
	p.header, p.seed = q.Get("headerType"), q.Get("seed")
	p.authority, p.extra = q.Get("authority"), q.Get("extra")
	p.pubkey, p.shortID, p.spiderX = q.Get("pbk"), q.Get("sid"), q.Get("spx")
	p.xhttpMode = q.Get("mode")
	p.multi = truthy(p.xhttpMode) || p.xhttpMode == "multi"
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
	// Xray removed allowInsecure. Keep the intent so an imported link still
	// connects: the certificate the server presents is pinned instead.
	for _, key := range []string{"allowInsecure", "insecure"} {
		if q.Has(key) {
			p.insecure = p.insecure || q.Get(key) == "" || truthy(q.Get(key))
		}
	}
	// Some generators double-encode the leading slash (path=%252Froute).
	// ParseQuery removes one layer, leaving %2Froute, which Xray would send as
	// a different WebSocket path.
	if strings.HasPrefix(strings.ToLower(p.path), "%2f") {
		if decoded, err := url.PathUnescape(p.path); err == nil && strings.HasPrefix(decoded, "/") {
			p.path = decoded
		}
	}
	user, pass, hasPass := "", "", false
	if u.User != nil {
		user = u.User.Username()
		pass, hasPass = u.User.Password()
	}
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
	case "anytls":
		if hasPass || user == "" {
			return peer{}, badLink
		}
		p.settings = dict{"password": user}
		if p.network == "" || p.network == "tcp" {
			p.network = "tcp"
		} else {
			return peer{}, errors.New("an AnyTLS link carries its own transport; remove the transport type")
		}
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
	case "socks", "http":
		// Xray takes a single flat outbound. config supplies the address and
		// port of this session's forwarder, including for chained profiles.
		if hasPass {
			p.settings = dict{"user": user, "pass": pass}
		}
	default:
		return peer{}, badLink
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
		Add, ID, Scy, Net, Host, Path, TLS, SNI, Alpn, Fp, Type, Ps string
		Port, Aid                                                   string
		AllowInsecure                                               any
	}
	if json.Unmarshal(raw, &v) != nil || v.ID == "" || (v.Aid != "" && v.Aid != "0") {
		return peer{}, badLink
	}
	p := peer{protocol: "vmess", host: v.Add, network: v.Net, wsHost: v.Host, path: v.Path, sni: v.SNI, header: v.Type, fp: v.Fp, name: strings.TrimSpace(v.Ps)}
	p.port, err = strconv.Atoi(strings.TrimSpace(v.Port))
	if err != nil {
		return peer{}, badLink
	}
	p.alpn = splitList(v.Alpn)
	if f, ok := v.AllowInsecure.(bool); ok && f {
		p.insecure = true
	}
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
		if p.xhttpMode == "multi" || truthy(p.xhttpMode) {
			p.multi = true
		}
		p.xhttpMode = ""
	} else if p.network == "xhttp" || p.network == "splithttp" {
		switch p.xhttpMode {
		case "", "auto", "packet-up", "stream-up", "stream-one":
		default:
			return errors.New("the XHTTP mode in this link is not valid")
		}
	} else {
		p.xhttpMode = ""
	}
	if p.authority != "" && (len(p.authority) > 253 || strings.ContainsAny(p.authority, "\r\n \t")) {
		return errors.New("the authority in this link is not valid")
	}
	if p.extra != "" {
		if len(p.extra) > 8192 {
			return errors.New("the XHTTP extra value is too long")
		}
		var extra map[string]any
		if json.Unmarshal([]byte(p.extra), &extra) != nil || extra == nil {
			return errors.New("the XHTTP extra value must be a JSON object")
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
		} else if p.http2 {
			tls["alpn"] = []string{"h2"}
		}
		if p.fp != "" {
			tls["fingerprint"] = p.fp
		}
		if p.ech != "" {
			tls["echConfigList"] = p.ech
		}
		if p.fragment == "tlshello" {
			tls["fragment"] = dict{"packets": "tlshello", "length": "100-200", "delay": "10-20"}
		}
		if p.verifyName != "" {
			tls["verifyPeerCertByName"] = p.verifyName
		}
		if p.pinned != "" {
			tls["pinnedPeerCertSha256"] = p.pinned
		}
		s["security"] = "tls"
		s["tlsSettings"] = tls
	}
	if p.tfo {
		s["sockopt"] = dict{"tcpFastOpen": true}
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
		g := dict{"serviceName": p.service, "multiMode": p.multi}
		if p.authority != "" {
			g["authority"] = p.authority
		}
		s["grpcSettings"] = g
	case "xhttp", "splithttp":
		x := dict{"path": p.path, "host": p.wsHost}
		if p.xhttpMode != "" {
			x["mode"] = p.xhttpMode
		}
		if p.authority != "" {
			x["authority"] = p.authority
		}
		if p.extra != "" {
			var extra map[string]any
			if json.Unmarshal([]byte(p.extra), &extra) == nil && extra != nil {
				x["extra"] = extra
			}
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
func (p peer) config(port int, target string, allowUDP bool) []byte {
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
	if p.mux > 1 {
		out["mux"] = dict{"enabled": true, "concurrency": p.mux}
	}
	c := dict{"log": dict{"loglevel": "warning"}, "inbounds": []dict{{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": dict{"auth": "noauth", "udp": allowUDP, "ip": "127.0.0.1"}}}, "outbounds": []dict{out}}
	b, _ := json.Marshal(c)
	return b
}

// peerFor builds the outbound for this profile: the manual fields when no
// share link is given, otherwise the link with every filled manual field
// applied on top. Nothing is normalised away, so a deliberate mismatch between
// the server name and the certificate survives to the core.
func (p Profile) peerFor() (peer, error) {
	q, err := parseLink(p.Link)
	if strings.TrimSpace(p.Link) == "" {
		q, err = manualPeer(p)
	}
	if err != nil {
		return q, err
	}
	q.override(p)
	if err := q.normalize(); err != nil {
		return q, err
	}
	return q, nil
}

// override applies the manual fields over whatever the link specified. An
// empty field leaves the link's value alone.
func (q *peer) override(p Profile) {
	if v := strings.TrimSpace(p.SNI); v != "" && q.secure {
		q.sni = v
	}
	if v := strings.TrimSpace(p.HostHeader); v != "" {
		q.wsHost = v
	}
	if v := strings.TrimSpace(p.Path); v != "" {
		q.path = v
	}
	if v := strings.TrimSpace(p.Authority); v != "" {
		q.authority = v
	}
	if v := strings.TrimSpace(p.Extra); v != "" {
		q.extra = v
	}
	if v := strings.TrimSpace(p.XHTTPMode); v != "" {
		q.xhttpMode = v
	}
	if p.Multi {
		q.multi = true
	}
	if v := strings.TrimSpace(p.HeaderType); v != "" {
		q.header = v
	}
	if v := strings.TrimSpace(p.Seed); v != "" {
		q.seed = v
	}
	if v := strings.TrimSpace(p.Method); v != "" && q.protocol == "shadowsocks" {
		q.settings["method"] = v
	}
	if v := strings.TrimSpace(p.VMessSecurity); v != "" && q.protocol == "vmess" {
		q.settings["security"] = v
	}
	if p.EarlyData > 0 {
		q.ed = p.EarlyData
	}
	if v := strings.TrimSpace(p.ALPN); v != "" {
		q.alpn = splitList(v)
	}
	if v := strings.TrimSpace(p.FP); v != "" {
		q.fp = v
	}
	if v := strings.TrimSpace(p.Flow); v != "" {
		q.flow = v
		if q.flow == "none" {
			q.flow = ""
		}
		if _, ok := q.settings["flow"]; ok {
			q.settings["flow"] = q.flow
		}
	}
	if v := strings.TrimSpace(p.ServiceName); v != "" {
		q.service = v
	}
	if v := strings.TrimSpace(p.PBK); v != "" {
		q.pubkey = v
	}
	if v := strings.TrimSpace(p.SID); v != "" {
		q.shortID = v
	}
	if v := strings.TrimSpace(p.SPX); v != "" {
		q.spiderX = v
	}
	if v := strings.TrimSpace(p.VerifyName); v != "" {
		q.verifyName = v
	}
	if p.AllowInsecure {
		q.insecure = true
	}
	q.tfo, q.ech, q.http2 = p.TFO, strings.TrimSpace(p.ECH), p.HTTP2
	if p.Fragment == "tlshello" {
		q.fragment = p.Fragment
	}
}

// manualPeer builds an outbound from fields typed into the dashboard.
func manualPeer(p Profile) (peer, error) {
	host := strings.TrimSpace(p.ServerHost)
	if host == "" || !validHost(host) {
		return peer{}, errors.New("enter the server address")
	}
	if !validPort(p.ServerPort) {
		return peer{}, errors.New("enter the server port")
	}
	q := peer{
		protocol:   strings.ToLower(strings.TrimSpace(p.Proto)),
		name:       strings.TrimSpace(p.Name),
		host:       host,
		port:       p.ServerPort,
		network:    strings.ToLower(strings.TrimSpace(p.Network)),
		wsHost:     strings.TrimSpace(p.HostHeader),
		path:       strings.TrimSpace(p.Path),
		sni:        strings.TrimSpace(p.SNI),
		fp:         strings.TrimSpace(p.FP),
		flow:       strings.TrimSpace(p.Flow),
		service:    strings.TrimSpace(p.ServiceName),
		authority:  strings.TrimSpace(p.Authority),
		extra:      strings.TrimSpace(p.Extra),
		xhttpMode:  strings.TrimSpace(p.XHTTPMode),
		multi:      p.Multi,
		header:     strings.TrimSpace(p.HeaderType),
		seed:       strings.TrimSpace(p.Seed),
		pubkey:     strings.TrimSpace(p.PBK),
		shortID:    strings.TrimSpace(p.SID),
		spiderX:    strings.TrimSpace(p.SPX),
		alpn:       splitList(p.ALPN),
		insecure:   p.AllowInsecure,
		verifyName: strings.TrimSpace(p.VerifyName),
		tfo:        p.TFO,
		ech:        strings.TrimSpace(p.ECH),
		http2:      p.HTTP2,
		fragment:   strings.TrimSpace(p.Fragment),
		ed:         p.EarlyData,
	}
	if q.flow == "none" {
		q.flow = ""
	}
	security := strings.ToLower(strings.TrimSpace(p.Security))
	if security == "" && q.protocol == "trojan" {
		security = "tls"
	}
	switch security {
	case "", "none":
	case "tls":
		q.secure = true
	case "reality":
		q.secure, q.reality = true, true
	default:
		return peer{}, errors.New("choose security none, tls or reality")
	}
	credential := strings.TrimSpace(p.UUID)
	switch q.protocol {
	case "vless":
		if credential == "" {
			return peer{}, errors.New("enter the VLESS UUID")
		}
		encryption := strings.TrimSpace(p.Encryption)
		if encryption == "" {
			encryption = "none"
		}
		if encryption != "none" && !validEncryption(encryption) {
			return peer{}, errors.New("the encryption value is not valid")
		}
		q.settings = dict{"id": credential, "encryption": encryption, "flow": q.flow}
	case "vmess":
		if credential == "" {
			return peer{}, errors.New("enter the VMess UUID")
		}
		security := strings.TrimSpace(p.VMessSecurity)
		if security == "" {
			security = "auto"
		}
		q.settings = dict{"id": credential, "security": security}
	case "trojan":
		if credential == "" {
			return peer{}, errors.New("enter the Trojan password")
		}
		q.settings = dict{"password": credential}
	case "ss", "shadowsocks":
		q.protocol = "shadowsocks"
		if method := strings.TrimSpace(p.Method); method != "" {
			if credential == "" {
				return peer{}, errors.New("enter the Shadowsocks password")
			}
			q.settings = dict{"method": method, "password": credential}
		} else {
			method, password, err := shadowsocksCredentials(credential)
			if err != nil {
				return peer{}, err
			}
			q.settings = dict{"method": method, "password": password}
		}
	case "anytls":
		if credential == "" {
			return peer{}, errors.New("enter the AnyTLS password")
		}
		q.settings = dict{"password": credential}
		q.network = "tcp"
	case "socks", "http":
		q.settings = dict{}
		if user, pass, ok := strings.Cut(credential, ":"); ok && user != "" && pass != "" {
			q.settings = dict{"user": user, "pass": pass}
		}
	default:
		return peer{}, errors.New("choose VLESS, VMess, Trojan, Shadowsocks, SOCKS or HTTP")
	}
	return q, nil
}

// Inspect turns a share link into the editable fields of a profile, so the
// dashboard can show what a link contains and let it be changed afterwards.
// It keeps a parsed configuration even when its transport is unsupported, so
// the editor can open it and the user can fix the transport.
func Inspect(link string) (map[string]any, error) {
	p, err := inspectPeer(link)
	if err != nil {
		return nil, err
	}
	return inspectFields(p), nil
}

// inspectFields presents a parsed peer as the editable profile fields.
func inspectFields(p peer) map[string]any {
	security := "none"
	switch {
	case p.reality:
		security = "reality"
	case p.secure:
		security = "tls"
	}
	method, password := "", credential(p)
	if p.protocol == "shadowsocks" {
		method, password = text(p.settings["method"]), text(p.settings["password"])
	}
	vmessSecurity := ""
	if p.protocol == "vmess" {
		vmessSecurity = text(p.settings["security"])
	}
	fields := map[string]any{
		"proto":         p.protocol,
		"serverHost":    p.host,
		"serverPort":    p.port,
		"uuid":          password,
		"method":        method,
		"encryption":    text(p.settings["encryption"]),
		"vmessSecurity": vmessSecurity,
		"network":       p.network,
		"path":          p.path,
		"hostHeader":    p.wsHost,
		"authority":     p.authority,
		"serviceName":   p.service,
		"xhttpMode":     p.xhttpMode,
		"multi":         p.multi,
		"headerType":    p.header,
		"seed":          p.seed,
		"extra":         p.extra,
		"sni":           p.sni,
		"security":      security,
		"alpn":          strings.Join(p.alpn, ","),
		"fp":            p.fp,
		"flow":          p.flow,
		"pbk":           p.pubkey,
		"sid":           p.shortID,
		"spx":           p.spiderX,
		"verifyName":    p.verifyName,
		"allowInsecure": p.insecure,
		"earlyData":     p.ed,
	}
	if p.name != "" {
		fields["name"] = p.name
	}
	return fields
}

// inspectPeer parses and fills display defaults without rejecting a transport
// that Xray no longer offers; connecting still validates the full profile.
func inspectPeer(link string) (peer, error) {
	p, err := parseLinkFields(link)
	if err != nil {
		return p, err
	}
	if err := p.normalize(); err != nil {
		if p.network == "" {
			p.network = "tcp"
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
	}
	return p, nil
}

func text(v any) string {
	s, _ := v.(string)
	return s
}

// credential returns the secret a profile signs in with, in the form the
// matching manual field expects.
func credential(p peer) string {
	switch p.protocol {
	case "vless", "vmess":
		return text(p.settings["id"])
	case "trojan", "anytls":
		return text(p.settings["password"])
	case "shadowsocks":
		return text(p.settings["method"]) + ":" + text(p.settings["password"])
	case "socks", "http":
		user, pass := text(p.settings["user"]), text(p.settings["pass"])
		if user == "" {
			return ""
		}
		return user + ":" + pass
	}
	return ""
}

// pinCertificate reads the certificate the server presents and returns the
// SHA-256 Xray pins. This is the behaviour allowInsecure had before Xray
// removed it: the connection is trusted as presented, with no name check.
func pinCertificate(ctx context.Context, p peer) (string, error) {
	name := p.sni
	if name == "" {
		name = p.host
	}
	protos := p.alpn
	if len(protos) == 0 {
		protos = []string{"http/1.1"}
	}
	d := &tls.Dialer{
		Config:    &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: protos},
		NetDialer: &net.Dialer{Timeout: 8 * time.Second},
	}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(p.host, strconv.Itoa(p.port)))
	if err != nil {
		return "", fmt.Errorf("%s:%d did not answer with TLS: %w", p.host, p.port, err)
	}
	defer conn.Close()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return "", errors.New("the server did not answer with TLS")
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("the server presented no certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}

// checkCertificate proves the server certificate against the profile before the
// tunnel starts. Xray reports the same failure only after the local proxy is
// listening, which is why a broken profile used to look connected.
func checkCertificate(ctx context.Context, p peer) error {
	if !p.secure || p.reality || p.insecure || p.pinned != "" {
		return nil
	}
	name := p.verifyName
	if name == "" {
		name = p.sni
	}
	if name == "" {
		name = p.host
	}
	protos := p.alpn
	if len(protos) == 0 {
		protos = []string{"http/1.1"}
	}
	// A separate verification name means the name on the wire and the name the
	// certificate is checked against differ, so the chain is checked here and
	// the name afterwards.
	config := &tls.Config{ServerName: name, NextProtos: protos}
	if p.verifyName != "" {
		config.InsecureSkipVerify = true
	}
	d := &tls.Dialer{Config: config, NetDialer: &net.Dialer{Timeout: 8 * time.Second}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(p.host, strconv.Itoa(p.port)))
	if err != nil {
		return fmt.Errorf("the server certificate was rejected: %w. Set Verify certificate as, or turn on Allow insecure", err)
	}
	defer conn.Close()
	if p.verifyName == "" {
		return nil
	}
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return errors.New("the server did not answer with TLS")
	}
	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return errors.New("the server presented no certificate")
	}
	pool := x509.NewCertPool()
	for _, extra := range state.PeerCertificates[1:] {
		pool.AddCert(extra)
	}
	if _, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: p.verifyName, Intermediates: pool}); err != nil {
		return fmt.Errorf("the certificate does not cover %s: %w. Turn on Allow insecure to connect anyway", p.verifyName, err)
	}
	return nil
}
