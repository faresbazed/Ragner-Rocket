package winvpn

import (
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"strings"
)

// adapterName is the Wintun interface name sing-box creates for this app.
const adapterName = "Ragnar-Rocket"

// adapterGUID reproduces the GUID sing-tun derives for our Wintun adapter:
// the MD5 of "wintun" + interface name, read as a Windows GUID (the first
// three fields little-endian). Wintun registers the device under
// SWD\WINTUN\{GUID}, so the ID is stable across runs and never matches
// another VPN's adapter.
func adapterGUID(name string) string {
	sum := md5.Sum([]byte("wintun" + name))
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x",
		binary.LittleEndian.Uint32(sum[0:4]),
		binary.LittleEndian.Uint16(sum[4:6]),
		binary.LittleEndian.Uint16(sum[6:8]),
		sum[8:10], sum[10:16])
}

func adapterInstanceID(name string) string {
	return `SWD\WINTUN\{` + adapterGUID(name) + `}`
}

// ownEnginePath reports whether path is a sing-box.exe launched from one of
// Ragnar-Rocket's own folders: a per-run cache directory or the engine
// directory handed to this launch (unbundled builds). Other VPNs' engines
// and other copies of sing-box.exe never match.
func ownEnginePath(path, dir, cachePrefix string) bool {
	lower := normalizeWinPath(path)
	if !strings.HasSuffix(lower, `\sing-box.exe`) {
		return false
	}
	if cachePrefix != "" && strings.HasPrefix(lower, strings.ToLower(cachePrefix)) {
		return true
	}
	return lower == normalizeWinPath(dir)+`\sing-box.exe`
}

// normalizeWinPath compares Windows paths independently of the host platform.
func normalizeWinPath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	return strings.ToLower(strings.TrimRight(p, `\`))
}
