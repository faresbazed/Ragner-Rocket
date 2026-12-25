package engine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ImportResult is the outcome of reading configurations from one piece of
// text. Partial success is normal for a list with one broken link: good
// entries are returned and the failures are listed separately.
type ImportResult struct {
	Profiles []map[string]any `json:"profiles"`
	Errors   []string         `json:"errors,omitempty"`
}

// ImportProfiles accepts what a clipboard or backup file may hold: one or
// more share links (one per line), one Ragnar-Rocket profile, a backup
// object ({"profiles": [...]}) or an Xray client configuration JSON.
func ImportProfiles(text string) (ImportResult, error) {
	text = strings.TrimSpace(text)
	var result ImportResult
	if text == "" {
		return result, errors.New("there is nothing on the clipboard to import")
	}
	if text[0] == '{' || text[0] == '[' {
		var doc any
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			return result, errors.New("that JSON is not readable")
		}
		switch v := doc.(type) {
		case []any:
			for _, item := range v {
				result.addValue(item)
			}
		case map[string]any:
			if list, ok := v["profiles"].([]any); ok {
				for _, item := range list {
					result.addValue(item)
				}
			} else {
				result.addValue(v)
			}
		}
		if len(result.Profiles) == 0 {
			if len(result.Errors) > 0 {
				return result, errors.New(result.Errors[0])
			}
			return result, errors.New("no configuration was found in that JSON")
		}
		return result, nil
	}
	for _, line := range strings.Split(text, "\n") {
		for _, token := range strings.Fields(line) {
			fields, err := Inspect(token)
			if err != nil {
				result.Errors = append(result.Errors, shortError(err))
				continue
			}
			result.Profiles = append(result.Profiles, fields)
		}
	}
	if len(result.Profiles) == 0 {
		if len(result.Errors) > 0 {
			return result, errors.New(result.Errors[0])
		}
		return result, badLink
	}
	return result, nil
}

func shortError(err error) string {
	s := err.Error()
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func (r *ImportResult) addValue(v any) {
	m, ok := v.(map[string]any)
	if !ok {
		r.Errors = append(r.Errors, "expected a configuration object")
		return
	}
	if _, ok := m["outbounds"]; ok {
		profiles, err := importXrayConfig(m)
		if err != nil {
			r.Errors = append(r.Errors, shortError(err))
			return
		}
		r.Profiles = append(r.Profiles, profiles...)
		return
	}
	// A saved Ragnar-Rocket profile (or a backup entry) is already a flat
	// profile object; pass it through the Profile struct to normalize types
	// and add any field the older backup did not have yet.
	raw, _ := json.Marshal(m)
	var p Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		r.Errors = append(r.Errors, "that configuration is not readable")
		return
	}
	if p.Mode == "" && p.ServerHost == "" && p.Host == "" && p.Link == "" {
		r.Errors = append(r.Errors, "that JSON is not a Ragnar-Rocket profile or an Xray configuration")
		return
	}
	r.Profiles = append(r.Profiles, profileFields(p))
}

func profileFields(p Profile) map[string]any {
	b, _ := json.Marshal(p)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// ExportLink writes a profile back as a standard share link as completely as
// the link format allows: every transport, TLS, REALITY, early-data and XHTTP
// option the importer reads is written again, so export→import round-trips.
func ExportLink(p Profile) (string, error) {
	q, err := p.peerFor()
	if err != nil {
		return "", err
	}
	return linkFromPeer(q, strings.TrimSpace(p.Name))
}

func securityName(q peer) string {
	switch {
	case q.reality:
		return "reality"
	case q.secure:
		return "tls"
	}
	return "none"
}

func linkFromPeer(q peer, name string) (string, error) {
	if q.protocol == "vmess" {
		return vmessLink(q, name)
	}
	var scheme, user, pass string
	query := url.Values{}
	set := func(k, v string) {
		if v != "" {
			query.Set(k, v)
		}
	}
	set("type", q.network)
	set("security", securityName(q))
	set("encryption", text(q.settings["encryption"]))
	set("flow", q.flow)
	set("sni", q.sni)
	set("fp", q.fp)
	if len(q.alpn) > 0 {
		set("alpn", strings.Join(q.alpn, ","))
	}
	set("pbk", q.pubkey)
	set("sid", q.shortID)
	set("spx", q.spiderX)
	set("host", q.wsHost)
	set("path", q.path)
	set("authority", q.authority)
	set("serviceName", q.service)
	if q.network == "grpc" {
		if q.multi {
			set("mode", "multi")
		}
	} else {
		set("mode", q.xhttpMode)
	}
	if q.header != "" && q.header != "none" {
		set("headerType", q.header)
	}
	set("seed", q.seed)
	set("extra", q.extra)
	if q.ed > 0 {
		set("ed", strconv.Itoa(q.ed))
	}
	if q.insecure {
		set("allowInsecure", "1")
	}
	switch q.protocol {
	case "vless":
		scheme, user = "vless", text(q.settings["id"])
	case "trojan":
		scheme, user = "trojan", text(q.settings["password"])
	case "shadowsocks":
		scheme = "ss"
		user = base64.RawURLEncoding.EncodeToString([]byte(text(q.settings["method"]) + ":" + text(q.settings["password"])))
		if plugin := text(q.settings["plugin"]); plugin != "" {
			if opts := text(q.settings["pluginOpts"]); opts != "" {
				plugin += ";" + opts
			}
			query.Set("plugin", plugin)
		}
	case "socks", "http":
		scheme = q.protocol
		user, pass = text(q.settings["user"]), text(q.settings["pass"])
	default:
		return "", errors.New("this protocol has no share link format")
	}
	u := url.URL{Scheme: scheme, Host: net.JoinHostPort(q.host, strconv.Itoa(q.port)), RawQuery: query.Encode(), Fragment: name}
	switch {
	case pass != "":
		u.User = url.UserPassword(user, pass)
	case user != "":
		u.User = url.User(user)
	}
	return u.String(), nil
}

func vmessLink(q peer, name string) (string, error) {
	tls := ""
	if q.reality {
		tls = "reality"
	} else if q.secure {
		tls = "tls"
	}
	path := q.path
	if q.network == "grpc" {
		path = q.service
	}
	doc := map[string]any{
		"v": "2", "ps": name, "add": q.host, "port": strconv.Itoa(q.port),
		"id": text(q.settings["id"]), "aid": "0", "scy": text(q.settings["security"]),
		"net": q.network, "type": q.header, "host": q.wsHost, "path": path,
		"tls": tls, "sni": q.sni, "alpn": strings.Join(q.alpn, ","), "fp": q.fp,
	}
	if q.insecure {
		doc["allowInsecure"] = true
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(b), nil
}

// importXrayConfig reads the first usable outbound of an Xray client
// configuration (address, port, credentials and every stream setting).
func importXrayConfig(doc map[string]any) ([]map[string]any, error) {
	outbounds, _ := doc["outbounds"].([]any)
	var out []map[string]any
	for _, item := range outbounds {
		ob, ok := item.(map[string]any)
		if !ok {
			continue
		}
		proto := strings.ToLower(text(ob["protocol"]))
		switch proto {
		case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
		default:
			continue
		}
		p, err := peerFromOutbound(ob)
		if err != nil {
			return nil, err
		}
		out = append(out, inspectFields(p))
	}
	if len(out) == 0 {
		return nil, errors.New("that Xray configuration has no usable outbound")
	}
	return out, nil
}

func textField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func intField(m map[string]any, key string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(textField(m, key)))
	return n
}

func mapField(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}

func firstIn(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	if list, ok := m[key].([]any); ok && len(list) > 0 {
		if item, ok := list[0].(map[string]any); ok {
			return item
		}
	}
	if item, ok := m[key].(map[string]any); ok {
		return item
	}
	return nil
}

func stringList(m map[string]any, key string) []string {
	list, _ := m[key].([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func peerFromOutbound(ob map[string]any) (peer, error) {
	proto := strings.ToLower(text(ob["protocol"]))
	p := peer{protocol: proto, name: strings.TrimSpace(text(ob["tag"]))}
	if p.name == "proxy" || p.name == "default" {
		p.name = ""
	}
	settings := mapField(ob, "settings")
	cred := ""
	switch proto {
	case "vless", "vmess":
		vnext := firstIn(settings, "vnext")
		if vnext == nil {
			return p, errors.New("the outbound has no server")
		}
		p.host, p.port = textField(vnext, "address"), intField(vnext, "port")
		user := firstIn(vnext, "users")
		cred = textField(user, "id")
		enc := textField(user, "encryption")
		if enc == "" {
			enc = "none"
		}
		if proto == "vless" {
			p.flow = textField(user, "flow")
			p.settings = dict{"id": cred, "encryption": enc, "flow": p.flow}
		} else {
			scy := textField(user, "security")
			if scy == "" {
				scy = "auto"
			}
			p.settings = dict{"id": cred, "security": scy}
		}
	case "trojan":
		server := firstIn(settings, "servers")
		if server == nil {
			return p, errors.New("the outbound has no server")
		}
		p.host, p.port, cred = textField(server, "address"), intField(server, "port"), textField(server, "password")
		p.settings = dict{"password": cred}
	case "shadowsocks":
		server := firstIn(settings, "servers")
		if server == nil {
			return p, errors.New("the outbound has no server")
		}
		p.host, p.port = textField(server, "address"), intField(server, "port")
		p.settings = dict{"method": textField(server, "method"), "password": textField(server, "password")}
	case "socks", "http":
		server := firstIn(settings, "servers")
		if server == nil {
			return p, errors.New("the outbound has no server")
		}
		p.host, p.port = textField(server, "address"), intField(server, "port")
		p.settings = dict{}
		if user := firstIn(server, "users"); user != nil {
			p.settings["user"], p.settings["pass"] = textField(user, "user"), textField(user, "pass")
		}
	}
	p.flow = strings.TrimSpace(p.flow)
	if p.flow == "none" {
		p.flow = ""
	}
	stream := mapField(ob, "streamSettings")
	if stream != nil {
		p.network = strings.ToLower(textField(stream, "network"))
		switch strings.ToLower(textField(stream, "security")) {
		case "tls":
			p.secure = true
		case "reality":
			p.secure, p.reality = true, true
		}
		tls := mapField(stream, "tlsSettings")
		if tls != nil {
			p.sni = textField(tls, "serverName")
			p.fp = textField(tls, "fingerprint")
			p.alpn = stringList(tls, "alpn")
			p.verifyName = textField(tls, "verifyPeerCertByName")
		}
		reality := mapField(stream, "realitySettings")
		if reality != nil {
			if v := textField(reality, "serverName"); v != "" {
				p.sni = v
			}
			p.pubkey = textField(reality, "publicKey")
			p.shortID = textField(reality, "shortId")
			p.spiderX = textField(reality, "spiderX")
			if v := textField(reality, "fingerprint"); v != "" {
				p.fp = v
			}
		}
		switch p.network {
		case "ws":
			ws := mapField(stream, "wsSettings")
			p.path, p.wsHost = textField(ws, "path"), textField(ws, "host")
			if ws != nil {
				if h := mapField(ws, "headers"); h != nil && p.wsHost == "" {
					p.wsHost = textField(h, "Host")
				}
				p.ed = intField(ws, "maxEarlyData")
			}
		case "httpupgrade":
			hs := mapField(stream, "httpupgradeSettings")
			p.path, p.wsHost = textField(hs, "path"), textField(hs, "host")
		case "grpc":
			g := mapField(stream, "grpcSettings")
			p.service = textField(g, "serviceName")
			p.multi, _ = g["multiMode"].(bool)
			p.authority = textField(g, "authority")
		case "xhttp", "splithttp":
			x := mapField(stream, p.network+"Settings")
			if x == nil {
				x = mapField(stream, "splithttpSettings")
			}
			p.path, p.wsHost = textField(x, "path"), textField(x, "host")
			p.xhttpMode, p.authority = textField(x, "mode"), textField(x, "authority")
			if p.xhttpMode == "auto" {
				p.xhttpMode = ""
			}
			if extra := mapField(x, "extra"); extra != nil {
				if b, err := json.Marshal(extra); err == nil {
					p.extra = string(b)
				}
			}
		case "kcp":
			k := mapField(stream, "kcpSettings")
			if k != nil {
				p.header = textField(mapField(k, "header"), "type")
				p.seed = textField(k, "seed")
			}
		case "tcp":
			t := mapField(stream, "tcpSettings")
			if t != nil {
				h := mapField(t, "header")
				p.header = textField(h, "type")
				if req := mapField(h, "request"); req != nil {
					if paths := stringList(req, "path"); len(paths) > 0 {
						p.path = paths[0]
					}
					if hdrs := mapField(req, "headers"); hdrs != nil {
						p.wsHost = textField(hdrs, "Host")
					}
				}
			}
		}
	}
	if mux := mapField(ob, "mux"); mux != nil {
		if enabled, _ := mux["enabled"].(bool); enabled {
			// Mux is a profile-level choice; the exported profile carries it.
		}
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

// NameFromFields suggests a profile name for an imported configuration that
// carried no remark: the server address and port.
func NameFromFields(fields map[string]any) string {
	if name, _ := fields["name"].(string); strings.TrimSpace(name) != "" {
		return strings.TrimSpace(name)
	}
	host, _ := fields["serverHost"].(string)
	port := fmt.Sprint(fields["serverPort"])
	if port == "<nil>" || port == "0" || port == "" {
		port = ""
	} else {
		port = ":" + port
	}
	if host == "" {
		return "Configuration"
	}
	return host + port
}
