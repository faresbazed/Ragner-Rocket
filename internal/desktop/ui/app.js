'use strict';

const $ = (id) => document.getElementById(id);
const android = window.RocketAndroid;
const token = android || location.hash.slice(1);
history.replaceState(null, '', location.pathname);
const form = $('setup');

const DEFAULT_SESSIONS = 8;
// A single SlowDNS resolver serialises every lane sharing it; a handful of
// lanes is faster than a crowd on one resolver queue.
const SLOWDNS_SESSIONS = 4;

const TYPES = {
  vless: { label: 'VLESS', family: 'xray', sub: 'Xray · UUID' },
  vmess: { label: 'VMess', family: 'xray', sub: 'Xray · UUID' },
  trojan: { label: 'Trojan', family: 'xray', sub: 'Xray · password' },
  shadowsocks: { label: 'Shadowsocks', family: 'xray', sub: 'Xray · method and password' },
  socks: { label: 'SOCKS5', family: 'xray', sub: 'Xray · SOCKS5 exit' },
  http: { label: 'HTTP', family: 'xray', sub: 'Xray · HTTP exit' },
  ssh: { label: 'SSH', family: 'ssh', sub: 'SSH with optional SSL, Proxy, Payload, SlowDNS or Slipstream' },
};
const TYPE_ORDER = ['vless', 'vmess', 'trojan', 'shadowsocks', 'socks', 'http', 'ssh'];

// The transport picker matches the nine names and subtitles users know from
// other clients; aliases are translated to Xray's own network names.
const TRANSPORTS = [
  { value: 'none', label: 'none', sub: 'TCP' },
  { value: 'http', label: 'http', sub: 'HTTP Transport' },
  { value: 'h2', label: 'h2', sub: 'HTTP2 Transport' },
  { value: 'websocket', label: 'websocket', sub: 'Websocket Transport' },
  { value: 'mkcp', label: 'mkcp', sub: 'KCP/mKCP Transport' },
  { value: 'grpc', label: 'grpc', sub: 'GRPC Transport' },
  { value: 'quic', label: 'quic', sub: 'QUIC Transport' },
  { value: 'httpupgrade', label: 'httpupgrade', sub: 'HTTP Upgrade Transport' },
  { value: 'xhttp', label: 'xhttp', sub: 'XHTTP Transport' },
];
const SSH_TRANSPORTS = [
  { value: 'direct', label: 'direct', sub: 'Direct SSH connection' },
  { value: 'websocket', label: 'websocket', sub: 'WebSocket' },
];
const DNS_TUNNELS = [
  { value: 'none', label: 'Off', sub: 'No DNS tunnel' },
  { value: 'slowdns', label: 'SlowDNS', sub: 'Run the connection inside a DNSTT (SlowDNS) tunnel' },
  { value: 'slipstream', label: 'Slipstream', sub: 'Run the connection inside a Slipstream DNS tunnel' },
];
const UDP_OPTIONS = [
  { value: 'on', label: 'On', sub: 'Carry UDP when the protocol supports it' },
  { value: 'off', label: 'Off', sub: 'TCP only' },
];
const FRAGMENT_OPTIONS = [
  { value: 'off', label: 'Off' },
  { value: 'tlshello', label: 'On · tlshello', sub: 'Split the TLS handshake into pieces' },
];
const XHTTP_MODES = ['auto', 'packet-up', 'stream-up', 'stream-one'].map((v) => ({
  value: v,
  label: v,
  sub: v === 'auto' ? 'Choose per request' : v === 'packet-up' ? 'One upload request per packet' : v === 'stream-up' ? 'One upload stream' : 'One request for both directions',
}));
const HEADER_TYPES = ['none', 'srtp', 'utp', 'wechat-video', 'dtls', 'wireguard'].map((v) => ({ value: v, label: v }));

const SESSION_MODES = [
  { value: 'adaptive', label: 'Adaptive', sub: 'Start one session and add more as needed. Prefer less busy sessions.' },
  { value: 'tunnelkit', label: 'RagnarDNS', sub: 'Start all sessions immediately. Rotate connections and tune DNS manually.' },
];
const DNS_SWITCHES = ['autoEdns', 'adaptivePoll', 'rankDns', 'dnsQuic'];
const TUNING_DEFAULTS = { kcpWindow: 512, qnameLimit: 255, ednsSize: 0, pollMs: 500, pollMaxMs: 10000, pollBurst: 16 };
const DNS_TYPES = [
  {value: 'auto', label: 'Automatic', sub: 'Use each entry as written. Mix UDP, https:// and tls:// resolvers.'},
  {value: 'udp', label: 'UDP', sub: 'DNS over UDP · default port 53'},
  {value: 'https', label: 'HTTPS (DoH)', sub: 'DNS over HTTPS · default path /dns-query'},
  {value: 'tls', label: 'TLS (DoT)', sub: 'DNS over TLS · default port 853'},
];
let dnsType = 'auto';
function resolverList() {
  const text = $('resolver').value.trim();
  if (draft.dnsTunnel !== 'slowdns' || dnsType === 'auto') return text;
  return text.split(/[,\r\n]+/).map(entry => {
    let endpoint = entry.trim();
    if (!endpoint) throw Error('Enter a resolver.');
    if (dnsType === 'udp') {
      if (endpoint.includes('://')) throw Error('Use a hostname or IP for UDP.');
      return endpoint;
    }
    if (endpoint.includes('://') && !endpoint.startsWith(dnsType + '://')) throw Error('Select Automatic for mixed DNS transports.');
    if (!endpoint.includes('://')) {
      if (!endpoint.startsWith('[') && endpoint.split(':').length > 2) endpoint = `[${endpoint}]`;
      endpoint = dnsType + '://' + endpoint.replace(/:53(?=\/|$)/, '');
    }
    const url = new URL(endpoint);
    if (!url.hostname || url.username || url.password || /[?#]/.test(endpoint)) throw Error('Enter a DNS endpoint without credentials or query parameters.');
    if (dnsType === 'tls' && url.pathname) throw Error('TLS uses a hostname and optional port, without a path.');
    return dnsType === 'https' && !endpoint.slice(8).includes('/') ? endpoint + '/dns-query' : endpoint;
  }).join(', ');
}
const PROFILE_KEYS = [
  'sessionMode', ...DNS_SWITCHES, ...Object.keys(TUNING_DEFAULTS),
  'name', 'mode', 'port', 'sessions', 'autoPing', 'link', 'ns', 'pubkey', 'resolver', 'cert', 'host',
  'sshPort', 'username', 'password', 'privateKey', 'keyPassphrase', 'tls', 'fingerprint', 'sni', 'payload',
  'proxy', 'proto', 'serverHost', 'serverPort', 'uuid', 'method', 'encryption', 'network', 'path',
  'hostHeader', 'authority', 'security', 'alpn', 'fp', 'flow', 'serviceName', 'xhttpMode', 'multi',
  'headerType', 'seed', 'extra', 'vmessSecurity', 'pbk', 'sid', 'spx', 'verifyName', 'mux', 'allowInsecure',
  'tfo', 'udpRelay', 'ech', 'http2', 'fragment', 'earlyData', 'bond',
];

const protocolLabels = {
  vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', ss: 'Shadowsocks', shadowsocks: 'Shadowsocks',
  socks: 'SOCKS5', http: 'HTTP', anytls: 'AnyTLS',
};
const networkLabels = {
  tcp: 'TCP', ws: 'WebSocket', grpc: 'gRPC', xhttp: 'XHTTP', splithttp: 'XHTTP', httpupgrade: 'HTTPUpgrade',
  kcp: 'mKCP', h2: 'H2', quic: 'QUIC', http: 'HTTP',
};
const modeNames = {
  xray: 'Xray · Direct', 'slowdns-xray': 'SlowDNS · Xray', 'slipstream-xray': 'Slipstream · Xray',
  ssh: 'SSH · Direct', tls: 'SSH · SSL / TLS', ws: 'SSH · WebSocket', slowdns: 'SSH · SlowDNS',
  'slipstream-ssh': 'SSH · Slipstream', slipstream: 'Slipstream',
};

let state = 'loading',
  info = {},
  saved = [],
  selected = '',
  selectedID = '',
  activeTab = 'xray',
  editingID = '',
  activeID = '',
  last = null,
  knownError = '',
  busy = false,
  generation = 0,
  statusFailures = 0,
  timer,
  noticeTimer,
  editorOpen = false,
  settingAuto = false,
  exportData = null;

function blankDraft() {
  return {
    type: 'vless',
    transport: 'websocket',
    tls: 'none',
    dnsTunnel: 'none',
    sessionMode: 'adaptive',
    udpRelay: 'on',
    fragment: 'off',
    xhttpMode: 'auto',
    headerType: 'none',
    sshTransport: 'direct',
    sshTls: 'off',
  };
}
let draft = blankDraft();

// Inline Lucide icons (copied from icons.svg) so they render without
// external <use href> fetches in Android WebView and desktop browsers.
const ICONS = {
  "power": "<path d=\"M12 2v10\"/><path d=\"M18.4 6.6a9 9 0 1 1-12.77.04\"/>",
  "shield-check": "<path d=\"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z\"/><path d=\"m9 12 2 2 4-4\"/>",
  "shield": "<path d=\"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z\"/>",
  "zap": "<path d=\"M15.914 4a1.5 1.5 0 0 0-2.474-1.561l-9 9A1.5 1.5 0 0 0 5.5 14h4.002a.5.5 0 0 1 .471.666L8.086 20a1.5 1.5 0 0 0 2.475 1.56l9-9A1.5 1.5 0 0 0 18.5 10h-3.997a.5.5 0 0 1-.472-.667z\"/>",
  "terminal": "<path d=\"M12 19h8\"/><path d=\"m4 17 6-6-6-6\"/>",
  "globe": "<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20\"/><path d=\"M2 12h20\"/>",
  "network": "<rect x=\"16\" y=\"16\" width=\"6\" height=\"6\" rx=\"1\"/><rect x=\"2\" y=\"16\" width=\"6\" height=\"6\" rx=\"1\"/><rect x=\"9\" y=\"2\" width=\"6\" height=\"6\" rx=\"1\"/><path d=\"M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3\"/><path d=\"M12 12V8\"/>",
  "arrow-down-right": "<path d=\"m7 7 10 10\"/><path d=\"M17 7v10H7\"/>",
  "arrow-up-right": "<path d=\"M7 7h10v10\"/><path d=\"M7 17 17 7\"/>",
  "arrow-down-to-line": "<path d=\"M12 17V3\"/><path d=\"m6 11 6 6 6-6\"/><path d=\"M19 21H5\"/>",
  "arrow-up-from-line": "<path d=\"m18 9-6-6-6 6\"/><path d=\"M12 3v14\"/><path d=\"M5 21h14\"/>",
  "layers": "<path d=\"M12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83z\"/><path d=\"M2 12a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 12\"/><path d=\"M2 17a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 17\"/>",
  "layers-3": "<path d=\"M12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83z\"/><path d=\"M2 12a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 12\"/><path d=\"M2 17a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 17\"/>",
  "copy": "<rect width=\"14\" height=\"14\" x=\"8\" y=\"8\" rx=\"2\" ry=\"2\"/><path d=\"M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2\"/>",
  "check": "<path d=\"M20 6 9 17l-5-5\"/>",
  "clipboard-paste": "<path d=\"M12 14h8\"/><path d=\"M16 4h2a2 2 0 0 1 2 2v2.37\"/><path d=\"m17 17 3-3-3-3\"/><path d=\"M8 4H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-.37\"/><rect x=\"8\" y=\"2\" width=\"8\" height=\"4\" rx=\"1\"/>",
  "eye": "<path d=\"M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>",
  "eye-off": "<path d=\"M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.8 10.8 0 0 1-1.444 2.49\"/><path d=\"M14.084 14.158a3 3 0 0 1-4.242-4.242\"/><path d=\"M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143\"/><path d=\"m2 2 20 20\"/>",
  "bookmark": "<path d=\"M17 3a2 2 0 0 1 2 2v15a1 1 0 0 1-1.496.868l-4.512-2.578a2 2 0 0 0-1.984 0l-4.512 2.578A1 1 0 0 1 5 20V5a2 2 0 0 1 2-2z\"/>",
  "plus": "<path d=\"M5 12h14\"/><path d=\"M12 5v14\"/>",
  "trash-2": "<path d=\"M10 11v6\"/><path d=\"M14 11v6\"/><path d=\"M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6\"/><path d=\"M3 6h18\"/><path d=\"M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2\"/>",
  "x": "<path d=\"M18 6 6 18\"/><path d=\"m6 6 12 12\"/>",
  "circle-question-mark": "<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M9 9.5a3 2.5 0 0 1 6 0c0 2-2 2-3 3.5\"/><path d=\"M12 17h.01\"/>",
  "cable": "<path d=\"M17 19a1 1 0 0 1-1-1v-2a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v2a1 1 0 0 1-1 1z\"/><path d=\"M17 21v-2\"/><path d=\"M19 14V6.5a1 1 0 0 0-7 0v11a1 1 0 0 1-7 0V10\"/><path d=\"M21 21v-2\"/><path d=\"M3 5V3\"/><path d=\"M4 10a2 2 0 0 1-2-2V6a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2a2 2 0 0 1-2 2z\"/><path d=\"M7 5V3\"/>",
  "sliders-horizontal": "<path d=\"M10 5H3\"/><path d=\"M12 19H3\"/><path d=\"M14 3v4\"/><path d=\"M16 17v4\"/><path d=\"M21 12h-9\"/><path d=\"M21 19h-5\"/><path d=\"M21 5h-7\"/><path d=\"M8 10v4\"/><path d=\"M8 12H3\"/>",
  "chevron-down": "<path d=\"m6 9 6 6 6-6\"/>",
  "chevron-right": "<path d=\"m9 18 6-6-6-6\"/>",
  "chevron-left": "<path d=\"m15 18-6-6 6-6\"/>",
  "minus": "<path d=\"M5 12h14\"/>",
  "activity": "<path d=\"M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2\"/>",
  "clock-3": "<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 6v6h4\"/>",
  "folder-open": "<path d=\"m6 14 1.5-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.54 6a2 2 0 0 1-1.95 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H18a2 2 0 0 1 2 2v2\"/>",
  "rocket": "<path d=\"M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5\"/><path d=\"M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09\"/><path d=\"M9 12a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.4 22.4 0 0 1-4 2z\"/><path d=\"M9 12H4s.55-3.03 2-4c1.62-1.08 5 .05 5 .05\"/>",
  "settings-2": "<path d=\"M14 17H5\"/><path d=\"M19 7h-9\"/><circle cx=\"17\" cy=\"17\" r=\"3\"/><circle cx=\"7\" cy=\"7\" r=\"3\"/>",
  "arrow-right": "<path d=\"M5 12h14\"/><path d=\"m12 5 7 7-7 7\"/>",
  "server": "<rect width=\"20\" height=\"8\" x=\"2\" y=\"2\" rx=\"2\" ry=\"2\"/><rect width=\"20\" height=\"8\" x=\"2\" y=\"14\" rx=\"2\" ry=\"2\"/><line x1=\"6\" x2=\"6.01\" y1=\"6\" y2=\"6\"/><line x1=\"6\" x2=\"6.01\" y1=\"18\" y2=\"18\"/>",
  "waypoints": "<path d=\"m10.586 5.414-5.172 5.172\"/><path d=\"m18.586 13.414-5.172 5.172\"/><path d=\"M6 12h12\"/><circle cx=\"12\" cy=\"20\" r=\"2\"/><circle cx=\"12\" cy=\"4\" r=\"2\"/><circle cx=\"20\" cy=\"12\" r=\"2\"/><circle cx=\"4\" cy=\"12\" r=\"2\"/>",
  "route": "<path d=\"M9 5h8.5a1 1 0 0 1 0 7h-11a1 1 0 0 0 0 7H15\"/><circle cx=\"18\" cy=\"19\" r=\"3\"/><circle cx=\"6\" cy=\"5\" r=\"3\"/>",
  "lock-keyhole": "<circle cx=\"12\" cy=\"16\" r=\"1\"/><rect x=\"3\" y=\"10\" width=\"18\" height=\"12\" rx=\"2\"/><path d=\"M7 10V7a5 5 0 0 1 10 0v3\"/>",
  "circle-alert": "<circle cx=\"12\" cy=\"12\" r=\"10\"/><line x1=\"12\" x2=\"12\" y1=\"8\" y2=\"12\"/><line x1=\"12\" x2=\"12.01\" y1=\"16\" y2=\"16\"/>",
  "file-down": "<path d=\"M6 22a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h8a2.4 2.4 0 0 1 1.704.706l3.588 3.588A2.4 2.4 0 0 1 20 8v12a2 2 0 0 1-2 2z\"/><path d=\"M14 2v5a1 1 0 0 0 1 1h5\"/><path d=\"M12 18v-6\"/><path d=\"m9 15 3 3 3-3\"/>",
  "scan-line": "<path d=\"M3 7V5a2 2 0 0 1 2-2h2\"/><path d=\"M17 3h2a2 2 0 0 1 2 2v2\"/><path d=\"M21 17v2a2 2 0 0 1-2 2h-2\"/><path d=\"M7 21H5a2 2 0 0 1-2-2v-2\"/><path d=\"M7 12h10\"/>",
  "link-2": "<path d=\"M9 17H7A5 5 0 0 1 7 7h2\"/><path d=\"M15 7h2a5 5 0 1 1 0 10h-2\"/><line x1=\"8\" x2=\"16\" y1=\"12\" y2=\"12\"/>",
  "ethernet-port": "<path d=\"M10 8v1\"/><path d=\"M14 8v1\"/><path d=\"M18 8v1\"/><path d=\"M19 17a2 2 0 0 0-1.765 1.059l-.47.882A2 2 0 0 1 15 20H9a2 2 0 0 1-1.765-1.059l-.47-.882A2 2 0 0 0 5 17H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2z\"/><path d=\"M6 8v1\"/>",
  "radio": "<path d=\"M16.247 7.761a6 6 0 0 1 0 8.478\"/><path d=\"M19.075 4.933a10 10 0 0 1 0 14.134\"/><path d=\"M4.925 19.067a10 10 0 0 1 0-14.134\"/><path d=\"M7.753 16.239a6 6 0 0 1 0-8.478\"/><circle cx=\"12\" cy=\"12\" r=\"2\"/>",
  "toggle-left": "<circle cx=\"9\" cy=\"12\" r=\"3\"/><rect width=\"20\" height=\"14\" x=\"2\" y=\"5\" rx=\"7\"/>",
  "square-terminal": "<path d=\"m7 11 2-2-2-2\"/><path d=\"M11 13h4\"/><rect width=\"18\" height=\"18\" x=\"3\" y=\"3\" rx=\"2\" ry=\"2\"/>",
  "unplug": "<path d=\"m19 5 3-3\"/><path d=\"m2 22 3-3\"/><path d=\"M6.3 20.3a2.4 2.4 0 0 0 3.4 0L12 18l-6-6-2.3 2.3a2.4 2.4 0 0 0 0 3.4Z\"/><path d=\"M7.5 13.5 10 11\"/><path d=\"M10.5 16.5 13 14\"/><path d=\"m12 6 6 6 2.3-2.3a2.4 2.4 0 0 0 0-3.4l-2.6-2.6a2.4 2.4 0 0 0-3.4 0Z\"/>",
  "monitor-cog": "<path d=\"M12 17v4\"/><path d=\"m14.305 7.53.923-.382\"/><path d=\"m15.228 4.852-.923-.383\"/><path d=\"m16.852 3.228-.383-.924\"/><path d=\"m16.852 8.772-.383.923\"/><path d=\"m19.148 3.228.383-.924\"/><path d=\"m19.53 9.696-.382-.924\"/><path d=\"m20.772 4.852.924-.383\"/><path d=\"m20.772 7.148.924.383\"/><path d=\"M22 13v2a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7\"/><path d=\"M8 21h8\"/><circle cx=\"18\" cy=\"6\" r=\"3\"/>",
  "monitor-up": "<path d=\"m9 10 3-3 3 3\"/><path d=\"M12 13V7\"/><rect width=\"20\" height=\"14\" x=\"2\" y=\"3\" rx=\"2\"/><path d=\"M12 17v4\"/><path d=\"M8 21h8\"/>",
  "monitor-dot": "<path d=\"M12 17v4\"/><path d=\"M22 12.307V15a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8.693\"/><path d=\"M8 21h8\"/><circle cx=\"19\" cy=\"6\" r=\"3\"/>",
  "monitor": "<rect width=\"20\" height=\"14\" x=\"2\" y=\"3\" rx=\"2\"/><line x1=\"8\" x2=\"16\" y1=\"21\" y2=\"21\"/><line x1=\"12\" x2=\"12\" y1=\"17\" y2=\"21\"/>",
  "key-round": "<path d=\"M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z\"/><circle cx=\"16.5\" cy=\"7.5\" r=\".5\" fill=\"currentColor\"/>",
  "cloud": "<path d=\"M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9\"/>",
  "moon": "<path d=\"M20.985 12.486a9 9 0 1 1-9.473-9.472c.405-.022.617.46.402.803a6 6 0 0 0 8.268 8.268c.344-.215.825-.004.803.401\"/>",
  "snowflake": "<path d=\"m10 20-1.25-2.5L6 18\"/><path d=\"M10 4 8.75 6.5 6 6\"/><path d=\"m14 20 1.25-2.5L18 18\"/><path d=\"m14 4 1.25 2.5L18 6\"/><path d=\"m17 21-3-6h-4\"/><path d=\"m17 3-3 6 1.5 3\"/><path d=\"M2 12h6.5L10 9\"/><path d=\"m20 10-1.5 2 1.5 2\"/><path d=\"M22 12h-6.5L14 15\"/><path d=\"m4 10 1.5 2L4 14\"/><path d=\"m7 21 3-6-1.5-3\"/><path d=\"m7 3 3 6h4\"/>",
  "badge-check": "<path d=\"M3.85 8.62a4 4 0 0 1 4.78-4.77 4 4 0 0 1 6.74 0 4 4 0 0 1 4.78 4.78 4 4 0 0 1 0 6.74 4 4 0 0 1-4.77 4.78 4 4 0 0 1-6.75 0 4 4 0 0 1-4.78-4.77 4 4 0 0 1 0-6.76\"/><path d=\"m16 9-5.5 5.5L8 12\"/>",
  "wind": "<path d=\"M12.8 19.6A2 2 0 1 0 14 16H2\"/><path d=\"M17.5 8a2.5 2.5 0 1 1 2 4H2\"/><path d=\"M9.8 4.4A2 2 0 1 1 11 8H2\"/>",
  "binary": "<rect x=\"14\" y=\"14\" width=\"4\" height=\"6\" rx=\"2\"/><rect x=\"6\" y=\"4\" width=\"4\" height=\"6\" rx=\"2\"/><path d=\"M6 20h4\"/><path d=\"M14 10h4\"/><path d=\"M6 14h2v6\"/><path d=\"M14 4h2v6\"/>",
  "waves": "<path d=\"M2 12q2.5 2 5 0t5 0 5 0 5 0\"/><path d=\"M2 19q2.5 2 5 0t5 0 5 0 5 0\"/><path d=\"M2 5q2.5 2 5 0t5 0 5 0 5 0\"/>",
  "cpu": "<path d=\"M12 20v2\"/><path d=\"M12 2v2\"/><path d=\"M17 20v2\"/><path d=\"M17 2v2\"/><path d=\"M2 12h2\"/><path d=\"M2 17h2\"/><path d=\"M2 7h2\"/><path d=\"M20 12h2\"/><path d=\"M20 17h2\"/><path d=\"M20 7h2\"/><path d=\"M7 20v2\"/><path d=\"M7 2v2\"/><rect x=\"4\" y=\"4\" width=\"16\" height=\"16\" rx=\"2\"/><rect x=\"8\" y=\"8\" width=\"8\" height=\"8\" rx=\"1\"/>",
  "fingerprint": "<path d=\"M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4\"/><path d=\"M14 13.12c0 2.38 0 6.38-1 8.88\"/><path d=\"M17.29 21.02c.12-.6.43-2.3.5-3.02\"/><path d=\"M2 12a10 10 0 0 1 18-6\"/><path d=\"M2 16h.01\"/><path d=\"M21.8 16c.2-2 .131-5.354 0-6\"/><path d=\"M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2\"/><path d=\"M8.65 22c.21-.66.45-1.32.57-2\"/><path d=\"M9 6.8a6 6 0 0 1 9 5.2v2\"/>",
  "panel-top": "<rect width=\"18\" height=\"18\" x=\"3\" y=\"3\" rx=\"2\"/><path d=\"M3 9h18\"/>",
  "arrow-down": "<path d=\"M12 5v14\"/><path d=\"m19 12-7 7-7-7\"/>",
  "arrow-up": "<path d=\"m5 12 7-7 7 7\"/><path d=\"M12 19V5\"/>",
  "folder": "<path d=\"M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z\"/>",
  "heart-pulse": "<path d=\"M2 9.5a5.5 5.5 0 0 1 9.591-3.676.56.56 0 0 0 .818 0A5.49 5.49 0 0 1 22 9.5c0 2.29-1.5 4-3 5.5l-5.492 5.313a2 2 0 0 1-3 .019L5 15c-1.5-1.5-3-3.2-3-5.5\"/><path d=\"M3.22 13H9.5l.5-1 2 4.5 2-7 1.5 3.5h5.27\"/>",
  "circle-check": "<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"m16 9-5.5 5.5L8 12\"/>",
  "log-out": "<path d=\"m16 17 5-5-5-5\"/><path d=\"M21 12H9\"/><path d=\"M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4\"/>",
  "settings": "<path d=\"M9.671 4.136a2.34 2.34 0 0 1 4.659 0 2.34 2.34 0 0 0 3.319 1.915 2.34 2.34 0 0 1 2.33 4.033 2.34 2.34 0 0 0 0 3.831 2.34 2.34 0 0 1-2.33 4.033 2.34 2.34 0 0 0-3.319 1.915 2.34 2.34 0 0 1-4.659 0 2.34 2.34 0 0 0-3.32-1.915 2.34 2.34 0 0 1-2.33-4.033 2.34 2.34 0 0 0 0-3.831A2.34 2.34 0 0 1 6.35 6.051a2.34 2.34 0 0 0 3.319-1.915\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>",
  "save": "<path d=\"M15.2 3a2 2 0 0 1 1.4.6l3.8 3.8a2 2 0 0 1 .6 1.4V19a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z\"/><path d=\"M17 21v-7a1 1 0 0 0-1-1H8a1 1 0 0 0-1 1v7\"/><path d=\"M7 3v4a1 1 0 0 0 1 1h7\"/>",
  "pencil": "<path d=\"M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z\"/><path d=\"m15 5 4 4\"/>",
  "share-2": "<circle cx=\"18\" cy=\"5\" r=\"3\"/><circle cx=\"6\" cy=\"12\" r=\"3\"/><circle cx=\"18\" cy=\"19\" r=\"3\"/><path d=\"m8.59 13.51 6.83 3.98\"/><path d=\"m15.41 6.51-6.82 3.98\"/>",
};
// Phone locales with Arabic-Indic digits can display ٤٤٣ in a number input.
// Normalise every digit script before parsing so ports and sessions never
// turn into NaN or a wrong fallback.
function toInt(value, fallback = 0) {
  const ascii = String(value === undefined || value === null ? '' : value).replace(/[٠-٩۰-۹]/g, (d) =>
    String(d.charCodeAt(0) - (d >= '۰' ? 0x06f0 : 0x0660)),
  );
  const n = parseInt(ascii.replace(/[^0-9-]/g, ''), 10);
  return Number.isFinite(n) ? n : fallback;
}
function icon(name) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.innerHTML = ICONS[name] || '';
  return svg;
}
for (const root of [document, $('laneTemplate').content]) {
  root.querySelectorAll('[data-icon]').forEach((el) => el.replaceWith(icon(el.dataset.icon)));
}
function notice(text, success = false) {
  clearTimeout(noticeTimer);
  $('message').textContent = text;
  $('notice').classList.toggle('success', success);
  $('notice').firstElementChild.replaceWith(icon(success ? 'circle-check' : 'circle-alert'));
  $('notice').hidden = !text;
  if (success) noticeTimer = setTimeout(() => ($('notice').hidden = true), 3500);
}
$('dismiss').onclick = () => notice('');

async function api(op, data = {}, signal) {
  if (android) {
    let reply;
    try {
      reply = JSON.parse(android.call(op, JSON.stringify(data)));
    } catch (e) {
      throw new TypeError('The local Android bridge could not be reached.');
    }
    if (!reply) throw new TypeError('The local Android bridge did not answer.');
    if (reply.failed) throw Error(reply.failed);
    return reply.value;
  }
  if (!token) throw Error('Open Ragnar-Rocket again to start a new dashboard session.');
  const res = await fetch('/api/' + op, {
    method: 'POST',
    headers: { 'X-Rocket': token, 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
    signal: signal || AbortSignal.timeout(8000),
  });
  if (res.status === 403) throw Error('Session expired. Reopen Ragnar-Rocket.');
  const reply = await res.json();
  if (!res.ok) throw Error(reply.error || 'The request could not be completed.');
  return reply;
}

async function copyText(text, message) {
  if (android) await api('copy', { text });
  else await navigator.clipboard.writeText(text);
  if (message) notice(message, true);
}

// ---------------------------------------------------------------- pickers

function openPicker(title, options, current, onPick) {
  $('pickerTitle').textContent = title;
  const list = $('pickerList');
  list.textContent = '';
  for (const option of options) {
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'pickerRow';
    const text = document.createElement('span');
    text.className = 'pickerText';
    const name = document.createElement('strong');
    name.textContent = option.label;
    text.append(name);
    if (option.sub) {
      const sub = document.createElement('small');
      sub.textContent = option.sub;
      text.append(sub);
    }
    row.append(text);
    if (option.value === current) {
      const check = icon('check');
      check.classList.add('pickerCheck');
      row.append(check);
    }
    row.onclick = () => {
      $('picker').close();
      onPick(option.value);
    };
    list.append(row);
  }
  $('picker').showModal();
}
$('pickerClose').onclick = () => $('picker').close();

// ---------------------------------------------------------- profile <-> form

function emptyProfile() {
  const p = {};
  for (const key of PROFILE_KEYS) {
    if (key !== 'sessionMode' && !DNS_SWITCHES.includes(key) && !(key in TUNING_DEFAULTS)) p[key] = '';
  }
  Object.assign(p, {
    name: '', mode: 'xray', port: 0, sessions: DEFAULT_SESSIONS, autoPing: false,
    sshPort: 22, serverPort: 0, mux: true, udpRelay: 'on', fragment: 'off', tfo: false,
    multi: false, allowInsecure: false, http2: false, earlyData: 0, bond: false,
  });
  return p;
}

function transportLabel(value) {
  return (TRANSPORTS.find((t) => t.value === value) || { label: value }).label;
}
function sshTransportLabel(value) {
  const t = SSH_TRANSPORTS.find((x) => x.value === value);
  return t ? (t.value === 'websocket' ? 'WebSocket' : t.label) : value;
}

// The optional HTTP proxy is typed as host:port (or ip:port); the profile keeps
// a full proxy URL so the engine can tell http, https and socks5 apart.
function parseProxy(value) {
  let text = String(value || '').trim();
  let scheme = 'http';
  let user = '', pass = '', auth = false;
  const match = text.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (match) {
    scheme = match[1].toLowerCase();
    text = text.slice(match[0].length);
  }
  const at = text.lastIndexOf('@');
  if (at >= 0) {
    const info = text.slice(0, at);
    text = text.slice(at + 1);
    auth = true;
    const half = info.indexOf(':');
    try {
      user = decodeURIComponent(half >= 0 ? info.slice(0, half) : info);
      pass = half >= 0 ? decodeURIComponent(info.slice(half + 1)) : '';
    } catch {
      user = half >= 0 ? info.slice(0, half) : info;
      pass = half >= 0 ? info.slice(half + 1) : '';
    }
  }
  return { scheme, host: text.replace(/\/+$/, ''), auth, user, pass };
}

function buildProxy() {
  let raw = $('proxy').value.trim();
  if (!raw) return '';
  let scheme = 'http';
  const match = raw.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (match) {
    scheme = match[1].toLowerCase();
    raw = raw.slice(match[0].length);
  }
  raw = raw.replace(/^\/+|\/+$/g, '');
  let creds = '';
  const at = raw.lastIndexOf('@');
  if (at >= 0) {
    creds = raw.slice(0, at);
    raw = raw.slice(at + 1);
  }
  if ($('proxyAuth').checked) {
    const user = $('proxyUser').value.trim();
    const pass = $('proxyPass').value;
    if (user || pass) creds = encodeURIComponent(user) + ':' + encodeURIComponent(pass);
  }
  return `${scheme}://${creds ? creds + '@' : ''}${raw}`;
}
function transportFromNetwork(network, headerType) {
  const n = String(network || 'tcp').toLowerCase();
  const h = String(headerType || '').toLowerCase();
  if (n === 'tcp' || n === 'raw' || n === '') return h === 'http' ? 'http' : 'none';
  if (n === 'ws' || n === 'websocket') return 'websocket';
  if (n === 'kcp' || n === 'mkcp') return 'mkcp';
  if (n === 'xhttp' || n === 'splithttp') return 'xhttp';
  if (n === 'grpc' || n === 'httpupgrade' || n === 'h2' || n === 'quic') return n;
  return n;
}
function transportToProfile() {
  switch (draft.transport) {
    case 'none': return { network: 'tcp', headerType: '' };
    case 'http': return { network: 'tcp', headerType: 'http' };
    case 'websocket': return { network: 'ws', headerType: '' };
    case 'mkcp': return { network: 'kcp', headerType: draft.headerType === 'none' ? '' : draft.headerType };
    case 'grpc': return { network: 'grpc', headerType: '' };
    case 'httpupgrade': return { network: 'httpupgrade', headerType: '' };
    case 'xhttp': return { network: 'xhttp', headerType: '' };
    case 'h2': return { network: 'h2', headerType: '' };
    case 'quic': return { network: 'quic', headerType: '' };
    default: return { network: 'tcp', headerType: '' };
  }
}

function profileMode() {
  const family = TYPES[draft.type].family;
  if (family === 'xray') {
    if (draft.dnsTunnel === 'slowdns') return 'slowdns-xray';
    if (draft.dnsTunnel === 'slipstream') return 'slipstream-xray';
    return 'xray';
  }
  if (draft.dnsTunnel === 'slowdns') return 'slowdns';
  if (draft.dnsTunnel === 'slipstream') return 'slipstream-ssh';
  if (draft.sshTransport === 'websocket') return 'ws';
  if (draft.sshTls === 'on') return 'tls';
  return 'ssh';
}

function setValue(id, value) {
  const el = $(id);
  if (!el) return;
  if (el.type === 'checkbox') el.checked = !!value;
  else el.value = value === undefined || value === null ? '' : value;
}

function fillInputs(p) {
  for (const key of PROFILE_KEYS) {
    const el = $(key);
    if (!el || el.type === 'file' || el.type === 'range' || key === 'mode' || key === 'name') continue;
    if (el.type === 'checkbox') el.checked = !!p[key];
    else if (p[key] !== undefined && p[key] !== null) el.value = p[key];
  }
  if (p.resolver && p.mode?.startsWith('slowdns')) {
    const entries = p.resolver.split(/[,\r\n]+/).map(v => v.trim());
    $('resolver').value = entries.join(', ');
    dnsType = ['https','tls'].find(t => entries.every(v => v.startsWith(t + '://'))) || 'auto';
  }
  $('name').value = p.name || '';
  if (p.sni !== undefined) $('sniSsh').value = p.sni || '';
  const proxy = parseProxy(p.proxy);
  $('proxy').value = proxy.host;
  $('proxyAuth').checked = proxy.auth;
  $('proxyUser').value = proxy.auth ? proxy.user : '';
  $('proxyPass').value = proxy.auth ? proxy.pass : '';
  $('allowInsecureSsh').checked = !!p.allowInsecure;
}

function resetEditor() {
  form.reset();
  dnsType = 'auto';
  $('dnsSettings').open = false;
  draft = blankDraft();
  for (const key of PROFILE_KEYS) {
    const el = $(key);
    if (!el || key === 'mux' || key === 'autoPing') continue;
    if (el.type === 'checkbox') el.checked = false;
    else if (el.id !== 'name') el.value = '';
  }
  $('mux').checked = true;
  $('autoPing').checked = false;
  $('proxyAuth').checked = false;
  $('allowInsecureSsh').checked = false;
  $('sshPort').value = '22';
  $('sessions').value = DEFAULT_SESSIONS;
  for (const [key, value] of Object.entries(TUNING_DEFAULTS)) $(key).value = value;
  $('path').value = '';
  document.querySelectorAll('[data-reveal]').forEach((button) => reveal(button, false));
}

function draftFromProfile(p, isFull) {
  draft = blankDraft();
  if (isFull) {
    if (p.sessionMode === 'tunnelkit') draft.sessionMode = 'tunnelkit';
    // A standalone Slipstream profile from an older build is opened as an SSH
    // profile using the optional Slipstream tunnel, so it stays editable.
    if (['ssh', 'tls', 'ws', 'slowdns', 'slipstream-ssh', 'slipstream'].includes(p.mode)) {
      draft.type = 'ssh';
      // Keep imported credentials and host pins out of the form, but retain them on save.
      draft.sshKeys = {
        privateKey: p.privateKey || '',
        keyPassphrase: p.keyPassphrase || '',
        fingerprint: p.fingerprint || '',
      };
      draft.sshTransport = p.mode === 'ws' ? 'websocket' : 'direct';
      draft.sshTls = p.tls === 'on' || (p.tls !== 'off' && ['tls', 'ws'].includes(p.mode)) ? 'on' : 'off';
      draft.dnsTunnel = p.mode === 'slowdns' ? 'slowdns' : ['slipstream-ssh', 'slipstream'].includes(p.mode) ? 'slipstream' : 'none';
    } else {
      draft.type = TYPES[p.proto] ? p.proto : 'vless';
      draft.dnsTunnel = p.mode === 'slowdns-xray' ? 'slowdns' : p.mode === 'slipstream-xray' ? 'slipstream' : 'none';
    }
    if (TYPES[draft.type].family === 'xray') {
      draft.transport = transportFromNetwork(p.network, p.headerType);
      draft.tls = ['none', 'tls', 'reality'].includes(String(p.security).toLowerCase()) ? String(p.security).toLowerCase() : 'none';
      draft.udpRelay = p.udpRelay === 'off' ? 'off' : 'on';
      draft.fragment = p.fragment === 'tlshello' ? 'tlshello' : 'off';
      draft.xhttpMode = p.xhttpMode || 'auto';
      draft.headerType = p.headerType || 'none';
      if (p.headerType === 'none') draft.headerType = 'none';
    }
  } else {
    // fields read from a share link or an Xray JSON configuration
    draft.type = TYPES[p.proto] ? p.proto : 'vless';
    draft.transport = transportFromNetwork(p.network, p.headerType);
    draft.tls = ['none', 'tls', 'reality'].includes(String(p.security).toLowerCase()) ? String(p.security).toLowerCase() : 'none';
    draft.xhttpMode = p.xhttpMode || 'auto';
    draft.headerType = p.headerType || 'none';
    draft.udpRelay = 'on';
    draft.fragment = p.fragment === 'tlshello' ? 'tlshello' : 'off';
  }
}

function renderSummary() {
  const family = TYPES[draft.type].family;
  $('typeValue').textContent = TYPES[draft.type].label;
  $('xrayMain').hidden = family !== 'xray';
  $('sshMain').hidden = family !== 'ssh';
  $('transportValue').textContent = transportLabel(draft.transport);
  $('transportValueSsh').textContent = sshTransportLabel(draft.sshTransport);
  $('tlsValue').textContent = draft.tls === 'none' ? 'Off' : draft.tls === 'reality' ? 'Reality' : 'On';
  $('udpValue').textContent = draft.udpRelay === 'off' ? 'Off' : 'On';
  $('trNameValue').textContent = transportLabel(draft.transport);
  $('dnsTunnelValue').textContent = (DNS_TUNNELS.find((u) => u.value === draft.dnsTunnel) || { label: 'Off' }).label;
  $('sshTrValue').textContent = sshTransportLabel(draft.sshTransport);
  $('sshSsl').checked = draft.sshTls === 'on';
  $('sshSslFields').hidden = draft.sshTls !== 'on';
  $('proxyAuthFields').hidden = !$('proxyAuth').checked;
  $('trXhttpModeValue').textContent = draft.xhttpMode || 'auto';
  $('trHeaderTypeValue').textContent = draft.headerType || 'none';
  $('fragmentValue').textContent = draft.fragment === 'tlshello' ? 'On' : 'Off';
  $('tlsOn').checked = draft.tls !== 'none';
  $('realityOn').checked = draft.tls === 'reality';
  $('tlsFields').hidden = draft.tls === 'none';
  $('realityRow').hidden = draft.tls === 'none';

  // Protocol-specific main fields.
  const proto = draft.type;
  $('methodRow').hidden = proto !== 'shadowsocks';
  $('vmessSecurityRow').hidden = proto !== 'vmess';
  $('encryptionRow').hidden = proto !== 'vless';
  $('flowRow').hidden = proto !== 'vless';
  $('credLabel').textContent = proto === 'vless' || proto === 'vmess' ? 'UUID' : proto === 'trojan' || proto === 'shadowsocks' ? 'Password' : 'User:Password';
  $('uuid').placeholder = proto === 'vless' || proto === 'vmess' ? 'UUID' : proto === 'socks' || proto === 'http' ? 'Optional · user:password' : 'Password';

  // SSH local fields: SlowDNS supplies the SSH destination from the server.
  const slow = family === 'ssh' && draft.dnsTunnel === 'slowdns';
  $('sshHostRow').hidden = slow;
  $('sshPortRow').hidden = slow;

  // Transport page.
  $('xrayTransport').hidden = family !== 'xray';
  $('sshTransport').hidden = family !== 'ssh';
  const t = draft.transport;
  const hasHost = ['websocket', 'http', 'httpupgrade', 'xhttp'].includes(t);
  $('trHostRow').hidden = family !== 'xray' || !hasHost;
  $('trPathRow').hidden = family !== 'xray' || !hasHost;
  $('trServiceRow').hidden = family !== 'xray' || t !== 'grpc';
  $('trMultiRow').hidden = family !== 'xray' || t !== 'grpc';
  $('trXhttpModeRow').hidden = family !== 'xray' || t !== 'xhttp';
  $('trAuthorityRow').hidden = family !== 'xray' || !['grpc', 'xhttp'].includes(t);
  $('trHeaderTypeRow').hidden = family !== 'xray' || t !== 'mkcp';
  $('trSeedRow').hidden = family !== 'xray' || t !== 'mkcp';
  $('trEarlyRow').hidden = family !== 'xray' || t !== 'websocket';
  $('trExtraRow').hidden = family !== 'xray' || t !== 'xhttp';

  // SlowDNS / Slipstream are optional and mutually exclusive, under both Xray and SSH.
  const slowdns = draft.dnsTunnel === 'slowdns';
  const slipstream = draft.dnsTunnel === 'slipstream';
  $('dnsFields').hidden = draft.dnsTunnel === 'none';
  const quic = slowdns && $('dnsQuic').checked;
  $('keyRow').hidden = !slowdns || quic;
  $('certRow').hidden = !slipstream && !quic;
  const slowdnsXray = slowdns && family === 'xray';
  $('slowdnsHint').hidden = !slowdnsXray;
  $('slowdnsHint').textContent = slowdnsXray
    ? draft.tls === 'none'
      ? "Direct Xray over SlowDNS: connects through the DNS tunnel to the server's Xray/HAProxy entry; no SSH username or password is needed. SlowDNS already encrypts the tunnel, so plain WebSocket on port 80 (TLS off) is the fastest choice."
      : 'SlowDNS already encrypts the tunnel: TLS inside it adds a second TLS handshake and encryption layer. It still works, but plain WebSocket on port 80 (TLS off) is faster.'
    : "Direct Xray over SlowDNS: connects through the DNS tunnel to the server's Xray/HAProxy entry; no SSH username or password is needed.";
  // Muxing collapses the sessions into one connection; SlowDNS needs every
  // session to stay its own DNS tunnel.
  $('mux').disabled = slowdnsXray;
  if (slowdnsXray) $('mux').checked = false;
  $('muxHint').hidden = !slowdnsXray;
  const resolverCount = String($('resolver').value || '').split(/[,\n\r]+/).map((s) => s.trim()).filter(Boolean).length;
  const manual = slowdns && draft.sessionMode === 'tunnelkit';
  $('resolverTypeRow').hidden = $('dnsSettings').hidden = !slowdns;
  $('resolverTypeValue').textContent = DNS_TYPES.find(t => t.value === dnsType).label;
  $('sessionModeRow').hidden = !slowdns;
  $('sessionModeValue').textContent = SESSION_MODES.find(mode => mode.value === draft.sessionMode).label;
  $('sessionTuning').hidden = !manual || quic;
  for (const key of Object.keys(TUNING_DEFAULTS)) $(key).disabled = ['qnameLimit','kcpWindow'].includes(key) ? !manual || quic : !slowdns;
  $('ednsSize').disabled = !slowdns || $('autoEdns').checked;
  const bondOn = slowdns && !manual && $('bond').checked;
  $('bondRow').hidden = !slowdns || manual;
  $('rankDnsRow').hidden = manual || bondOn;
  const examples = { auto: 'IP:port, https://host/dns-query, tls://host', udp: 'host:53', https: 'https://host/dns-query', tls: 'tls://host:853' };
  $('resolver').placeholder = examples[slowdns ? dnsType : 'udp'];
  $('resolverHint').textContent = !slowdns ? 'Separate resolvers with commas.' :
    `${examples[dnsType]}. Separate entries with commas. ` + (manual ? 'Each session takes one resolver in turn.' : bondOn ? 'Each resolver gets a separate bonded path.' : 'Each session shares the resolver pool.');
  $('bondHintRow').hidden = !(slowdns && bondOn && resolverCount < 2);
  $('bondHint').textContent = 'Bonding needs at least two independent resolvers: add a second one (comma- or newline-separated), or turn bonding off to keep the plain pooled path.';
  $('sessionsHint').textContent = manual
    ? 'All sessions start immediately. New connections rotate across sessions. More sessions use more battery and data.'
    : !slowdns
      ? 'One session carries the first connection; more join as parallel streams need them, up to this limit.'
      : bondOn
        ? 'Every bonded session already uses all resolvers: 1–2 sessions is usually enough.'
        : resolverCount <= 1
          ? 'SlowDNS on one resolver: 2–4 sessions is usually fastest; each extra session shares the same resolver queue.'
          : 'SlowDNS stripes queries across your resolvers. Extra sessions share each resolver queue.';
  updateHints();
}

function updateHints() {
  const family = TYPES[draft.type].family;
  let udp = false;
  let message = '';
  if (family === 'xray') {
    const proto = draft.type;
    const underlayOff = draft.dnsTunnel !== 'none';
    const nativeUDP = ['vless', 'vmess', 'trojan'].includes(proto);
    const datagram = ['shadowsocks', 'socks'].includes(proto);
    const proxy = buildProxy();
    const plugin = /(^|\n)\s*plugin=/i.test($('extra').value);
    udp = draft.udpRelay !== 'off' && !underlayOff && (nativeUDP || datagram && !proxy && !plugin);
    message = udp
      ? 'TCP + UDP · Calls and QUIC require a UDP-capable server exit.'
      : draft.udpRelay === 'off'
        ? 'TCP only · UDP relay is turned off.'
        : underlayOff
          ? 'TCP only · DNS tunnel underlays cannot carry UDP calls or QUIC.'
          : proto === 'http'
            ? 'TCP only · HTTP exits cannot carry UDP.'
            : 'TCP only · This configuration cannot carry UDP calls or QUIC.';
  } else {
    message = 'TCP only · SSH and DNS tunnels cannot carry UDP calls or QUIC.';
  }
  const hint = $('udpHint');
  if (hint.textContent !== message) hint.textContent = message;
  hint.classList.toggle('limited', !udp);
  updateRouteText();
}

function updateRouteText() {
  if (state === 'online' || state === 'starting' || state === 'stopping') return;
  const chosen = chosenProfile();
  if (chosen) {
    $('route').textContent = `${chosen.name} · ${describe(chosen).text}`;
    return;
  }
  if (!editorOpen) {
    $('route').textContent = activeTab === 'openvpn' ? 'Managed by OpenVPN Connect' : 'No configuration';
    return;
  }
  const family = TYPES[draft.type].family;
  const dns = draft.dnsTunnel === 'slowdns' ? 'SlowDNS · ' : draft.dnsTunnel === 'slipstream' ? 'Slipstream · ' : '';
  if (family === 'xray') {
    $('route').textContent = `${dns}${TYPES[draft.type].label} · ${transportLabel(draft.transport)}`;
  } else {
    const ssl = draft.sshTls === 'on' ? ' · SSL' : '';
    $('route').textContent = `${dns}SSH · ${sshTransportLabel(draft.sshTransport)}${ssl}`;
  }
}

function showScreen(name) {
  const screens = { main: 'screenMain', transport: 'screenTransport', tls: 'screenTLS' };
  for (const [key, id] of Object.entries(screens)) $(id).hidden = key !== name;
}

function profileFamily(p) {
  const mode = (p && p.mode) || '';
  return ['ssh', 'tls', 'ws', 'slowdns', 'slipstream-ssh', 'slipstream'].includes(mode) ? 'ssh' : 'xray';
}

function profileKey(p) {
  return p.id || p.name || '';
}

function chosenProfile() {
  const key = selectedID || selected;
  if (!key) return null;
  return saved.find((p) => profileKey(p) === key || (!selectedID && p.name === selected)) || null;
}

function editingLocked() {
  return busy || state !== 'idle';
}

function setTabState(tab) {
  activeTab = tab;
  $('tabOpenVPN').setAttribute('aria-selected', String(tab === 'openvpn'));
  $('openvpnPanel').hidden = tab !== 'openvpn';
  $('addBox').hidden = $('configList').hidden = tab === 'openvpn';
  $('tabXray').setAttribute('aria-selected', String(activeTab === 'xray'));
  $('tabSsh').setAttribute('aria-selected', String(activeTab === 'ssh'));
}

function selectProfile(p) {
  selected = p.name || '';
  selectedID = profileKey(p);
  renderConfigList();
  updateRouteText();
  refreshLayout();
}

function setTab(tab) {
  setTabState(tab);
  const chosen = chosenProfile();
  if (!chosen || profileFamily(chosen) !== activeTab) {
    const first = saved.find((p) => profileFamily(p) === activeTab);
    selected = first ? first.name || '' : '';
    selectedID = first ? profileKey(first) : '';
  }
  $('addChoice').hidden = true;
  $('addConfig').hidden = false;
  renderConfigList();
  updateRouteText();
  refreshLayout();
}

function refreshLayout() {
  const online = state === 'online';
  const locked = editingLocked();
  const chosen = chosenProfile();
  $('setup').hidden = false;
  $('options').disabled = locked;
  $('importOpenVPN').disabled = $('openOpenVPN').disabled = locked;
  $('openvpnHint').hidden = !locked;
  $('save').disabled = busy || state !== 'idle' || !editorOpen;
  $('power').disabled = busy || state === 'stopping' || !(online || state === 'starting' || (state === 'idle' && chosen));
  $('addConfig').disabled = locked;
  for (const el of document.querySelectorAll('#addChoice button, .configRow button')) el.disabled = locked;
  $('autoPing').disabled = settingAuto || !online;
  $('pingSessions').disabled = !online || !(info.stats && info.stats.online);
}

function renderConfigList() {
  const list = $('configList');
  list.textContent = '';
  const items = saved.filter((p) => profileFamily(p) === activeTab);
  const chosen = chosenProfile();
  const empty = items.length === 0;
  $('tabEmpty').hidden = !empty || activeTab === 'openvpn';
  $('tabEmptyTitle').textContent = activeTab === 'ssh' ? 'No SSH configurations yet' : 'No Xray configurations yet';
  $('tabEmptyText').textContent =
    activeTab === 'ssh'
      ? 'Add an SSH server, or import an SSH link or backup.'
      : 'Add an Xray server, or import a share link or backup.';
  $('addBox').classList.toggle('compact', !empty);
  $('addConfig').classList.toggle('primary', empty);
  $('addConfig').classList.toggle('accent', !empty);
  $('addConfig').hidden = !$('addChoice').hidden;
  const locked = editingLocked();
  for (const p of items) {
    const summary = describe(p);
    const key = profileKey(p);
    const row = document.createElement('div');
    row.className = 'configRow';
    row.setAttribute('role', 'listitem');
    if (chosen && profileKey(chosen) === key) row.dataset.selected = 'true';
    if (info.active && p.id && p.id === info.active) row.dataset.active = 'true';
    const main = document.createElement('button');
    main.type = 'button';
    main.className = 'configMain';
    main.setAttribute('aria-label', `Use ${p.name}`);
    main.setAttribute('aria-pressed', row.dataset.selected === 'true' ? 'true' : 'false');
    const text = document.createElement('span');
    text.className = 'configText';
    const name = document.createElement('strong');
    name.textContent = p.name;
    const sub = document.createElement('small');
    sub.textContent = `${summary.text} · ${android ? 'Android VPN' : 'Windows VPN'}`;
    text.append(name, sub);
    const meta = document.createElement('span');
    meta.className = 'configMeta';
    const badge = document.createElement('span');
    badge.className = 'profileBadge';
    badge.textContent = summary.udp ? 'UDP' : 'TCP';
    badge.title = summary.udp ? 'Can carry UDP traffic' : 'TCP only';
    meta.append(badge);
    const check = icon('check');
    check.classList.add('configCheck');
    main.append(text, meta, check);
    main.onclick = () => selectProfile(p);
    const actions = document.createElement('div');
    actions.className = 'rowActions';
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.className = 'icon action';
    edit.title = 'Edit';
    edit.setAttribute('aria-label', 'Edit ' + p.name);
    edit.append(icon('pencil'));
    edit.onclick = () => openProfileObject(p);
    const share = document.createElement('button');
    share.type = 'button';
    share.className = 'icon action';
    share.title = 'Share or export';
    share.setAttribute('aria-label', 'Share or export ' + p.name);
    share.append(icon('share-2'));
    share.onclick = () => exportSavedProfile(p);
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'icon action';
    del.title = 'Delete';
    del.setAttribute('aria-label', 'Delete ' + p.name);
    del.append(icon('trash-2'));
    del.onclick = () => deleteProfile(p, false);
    for (const button of [edit, share, del]) {
      button.disabled = locked;
      actions.append(button);
    }
    row.append(main, actions);
    list.append(row);
  }
}

function afterProfileList(list) {
  saved = list || [];
  $('count').textContent = saved.length;
  $('count').hidden = !saved.length;
  if (!chosenProfile()) {
    const active = saved.find((p) => p.id && p.id === info.active);
    const inTab = saved.find((p) => profileFamily(p) === activeTab);
    const first = activeTab === 'openvpn' ? null : inTab || active || saved[0];
    selected = first ? first.name || '' : '';
    selectedID = first ? profileKey(first) : '';
  }
  renderConfigList();
  updateRouteText();
  refreshLayout();
}

function deleteProfile(p, fromLibrary) {
  confirmAction('Delete profile?', `Remove \u201c${p.name}\u201d from this device?`, 'Delete profile', async () => {
    const list = await api('delete', { id: p.id, name: p.name });
    const wasSelected = selectedID === profileKey(p) || selected === p.name;
    afterProfileList(list);
    if (wasSelected) {
      // Stay on the same tab; its empty state shows when the last profile went.
      const next = saved.find((q) => profileFamily(q) === activeTab);
      selected = next ? next.name || '' : '';
      selectedID = next ? profileKey(next) : '';
      renderConfigList();
      updateRouteText();
      refreshLayout();
    }
    if (fromLibrary) library();
    else if ($('modal').open) $('modal').close();
  });
}

async function exportSavedProfile(p) {
  const copy = Object.assign({}, p);
  if (!copy.name) copy.name = suggestName(copy);
  let link = '';
  try {
    const reply = await api('export', copy);
    link = typeof reply === 'string' ? reply : (reply && reply.link) || '';
  } catch (e) {
    link = '';
  }
  openExport('Export configuration', `Share or back up \u201c${p.name}\u201d.`, {
    link,
    json: JSON.stringify(copy, null, 2),
    filename: `ragnar-rocket-${(p.name || 'profile').replace(/[^\w.-]+/g, '-')}.json`,
  });
}

function closeEditor() {
  editorOpen = false;
  editingID = '';
  if ($('editorDialog').open) $('editorDialog').close();
  refreshLayout();
  updateRouteText();
}

function openEditor() {
  editorOpen = true;
  $('addChoice').hidden = true;
  $('addConfig').hidden = false;
  showScreen('main');
  if (!$('editorDialog').open) $('editorDialog').showModal();
  $('editorDialog').scrollTop = 0;
  renderSummary();
  refreshLayout();
  updateRouteText();
}

function startManual() {
  resetEditor();
  draft = blankDraft();
  if (activeTab === 'ssh') {
    draft.type = 'ssh';
    draft.transport = 'direct';
    draft.sshTransport = 'direct';
    draft.sshTls = 'off';
  }
  editingID = '';
  $('editorTitle').textContent = 'New configuration';
  $('name').value = '';
  notice('');
  openEditor();
  (activeTab === 'ssh' ? $('host') : $('serverHost')).focus();
}

// Build the profile object the backend receives from the current editor.
function validSessionSettings() {
  if (draft.dnsTunnel === 'slowdns') {
    try { resolverList(); } catch (err) { notice(err.message); $('resolver').focus(); return false; }
    $('pollMaxMs').min = $('pollMs').value || 20;
    $('qnameLimit').min = 105 + $('ns').value.trim().replace(/\.$/, '').length;
    const size = $('ednsSize').valueAsNumber;
    $('ednsSize').setCustomValidity(size > 0 && size < 512 ? 'Enter 0 or 512–4096 bytes.' : '');
    for (const key of Object.keys(TUNING_DEFAULTS)) {
      if (!$(key).checkValidity()) { $('dnsSettings').open = true; $(key).reportValidity(); return false; }
    }
  }
  return true;
}

function buildProfile() {
  const p = emptyProfile();
  const family = TYPES[draft.type].family;
  p.mode = profileMode();
  p.name = $('name').value.trim();
  p.sessions = Math.min(32, Math.max(1, Math.round(toInt($('sessions').value, 1)) || 1));
  if (draft.dnsTunnel === 'slowdns') {
    for (const key of DNS_SWITCHES) {
      if ($(key).checked && !(key === 'rankDns' && $('rankDnsRow').hidden)) p[key] = true;
    }
    for (const key of ['pollMs', 'pollMaxMs', 'pollBurst', 'ednsSize']) {
      const value = $(key).valueAsNumber;
      if (value !== TUNING_DEFAULTS[key] && $(key).validity.valid) p[key] = value;
    }
    if (draft.sessionMode === 'tunnelkit') {
      p.sessionMode = 'tunnelkit';
      if (!p.dnsQuic) for (const key of ['kcpWindow', 'qnameLimit']) p[key] = $(key).valueAsNumber;
    } else {
      p.bond = $('bond').checked;
    }
  }
  p.autoPing = $('autoPing').checked;
  p.proxy = buildProxy();
  p.payload = $('payload').value.trim();
  if (family === 'xray') {
    p.proto = draft.type;
    p.serverHost = $('serverHost').value.trim();
    p.serverPort = toInt($('serverPort').value, 0);
    p.uuid = $('uuid').value.trim();
    p.method = $('method').value.trim();
    p.vmessSecurity = $('vmessSecurity').value.trim();
    p.encryption = $('encryption').value.trim();
    p.flow = $('flow').value.trim();
    const t = transportToProfile();
    p.network = t.network;
    p.headerType = t.headerType;
    p.hostHeader = $('hostHeader').value.trim();
    p.path = $('path').value.trim() || '/';
    p.serviceName = $('serviceName').value.trim();
    p.multi = $('multi').checked;
    p.xhttpMode = draft.xhttpMode === 'auto' ? '' : draft.xhttpMode;
    p.authority = $('authority').value.trim();
    p.seed = $('seed').value.trim();
    p.earlyData = toInt($('earlyData').value, 0);
    p.extra = $('extra').value.trim();
    p.security = draft.tls;
    p.sni = $('sni').value.trim();
    p.alpn = $('alpn').value.trim();
    p.fp = $('fp').value.trim();
    p.pbk = $('pbk').value.trim();
    p.sid = $('sid').value.trim();
    p.spx = $('spx').value.trim();
    p.verifyName = $('verifyName').value.trim();
    p.allowInsecure = $('allowInsecure').checked;
    p.ech = $('ech').value.trim();
    p.http2 = $('http2').checked;
    p.fragment = draft.fragment;
    p.tfo = $('tfo').checked;
    p.mux = draft.dnsTunnel !== 'slowdns' && $('mux').checked;
    p.udpRelay = draft.udpRelay;
    if (draft.dnsTunnel !== 'none') {
      p.ns = $('ns').value.trim();
      p.resolver = resolverList();
      p.pubkey = draft.dnsTunnel === 'slowdns' ? $('pubkey').value.trim() : '';
      p.cert = draft.dnsTunnel === 'slipstream' || p.dnsQuic ? $('cert').value.trim() : '';
    }
  } else {
    p.host = $('host').value.trim();
    p.sshPort = toInt($('sshPort').value, 22) || 22;
    p.username = $('username').value.trim();
    p.password = $('password').value;
    Object.assign(p, draft.sshKeys);
    p.sni = $('sniSsh').value.trim();
    p.tls = draft.sshTls;
    p.allowInsecure = $('allowInsecureSsh').checked;
    if (draft.dnsTunnel !== 'none') {
      p.ns = $('ns').value.trim();
      p.resolver = resolverList();
      p.pubkey = draft.dnsTunnel === 'slowdns' ? $('pubkey').value.trim() : '';
      p.cert = draft.dnsTunnel === 'slipstream' || p.dnsQuic ? $('cert').value.trim() : '';
    }
    if (draft.dnsTunnel === 'slowdns') p.host = '';
  }
  return p;
}

function profileFromFields(fields) {
  const p = emptyProfile();
  const known = new Set(PROFILE_KEYS);
  for (const [key, value] of Object.entries(fields)) {
    if (known.has(key) && value !== undefined && value !== null) p[key] = value;
  }
  if (!p.mode) p.mode = 'xray';
  if (!['xray', 'slowdns-xray', 'slipstream-xray'].includes(p.mode)) {
    if (p.mode === 'ssh') p.sshPort = p.sshPort || 22;
  }
  if (!p.sessions || p.sessions < 1) p.sessions = DEFAULT_SESSIONS;
  if (p.sessions > 32) p.sessions = 32;
  if (['xray', 'slowdns-xray', 'slipstream-xray'].includes(p.mode)) {
    if (!p.proto) p.proto = 'vless';
    if (!p.security) p.security = 'none';
    if (!p.network) p.network = 'tcp';
  }
  if (!p.udpRelay) p.udpRelay = 'on';
  if (!p.fragment) p.fragment = 'off';
  if (p.mode === 'slowdns-xray') p.mux = false;
  return p;
}

function suggestName(p) {
  if (p.name && p.name.trim()) return p.name.trim();
  if (p.serverHost) return `${p.serverHost}${p.serverPort ? ':' + p.serverPort : ''}`;
  if (p.host) return `${p.host}${p.sshPort ? ':' + p.sshPort : ''}`;
  if (p.ns) return p.ns;
  return 'Configuration';
}

function sameSettings(a, b) {
  const keys = PROFILE_KEYS.filter((k) => k !== 'name' && k !== 'id' && k !== 'autoPing');
  for (const key of keys) {
    const left = a[key] === undefined || a[key] === null ? '' : a[key];
    const right = b[key] === undefined || b[key] === null ? '' : b[key];
    if (String(left) !== String(right)) return false;
  }
  return true;
}

async function openFields(fields) {
  if (fields && typeof fields.mode === 'string') {
    return openProfileObject(fields);
  }
  resetEditor();
  const p = profileFromFields(Object.assign({ mode: 'xray' }, fields));
  draftFromProfile(p, false);
  fillInputs(p);
  $('sniSsh').value = p.sni || '';
  $('path').value = p.path || '/';
  editingID = '';
  $('editorTitle').textContent = 'New configuration';
  notice('');
  openEditor();
  setTabState(profileFamily(p));
  renderConfigList();
}

async function openProfileObject(p) {
  let profile = Object.assign({}, p);
  if (!profile.mode || profile.mode === 'local') {
    if (profile.mode === 'local') {
      notice('This saved configuration used the removed local SOCKS proxy and cannot be opened.');
      return;
    }
    profile.mode = 'xray';
  }
  if (profile.link && !profile.proto && !profile.serverHost && !profile.host) {
    try {
      const parsed = await api('parse', { link: profile.link });
      const fields = parsed.profiles && parsed.profiles[0];
      if (fields) {
        const overrides = {};
        for (const key of ['name', 'id', 'sessions', 'autoPing', 'sni', 'verifyName', 'allowInsecure', 'payload', 'proxy']) {
          const v = profile[key];
          if (v !== undefined && v !== '' && v !== false && v !== null) overrides[key] = v;
        }
        if (profile.mode === 'slowdns-xray') {
          for (const key of ['mode', 'ns', 'resolver', 'pubkey', 'cert', 'bond', 'sessionMode', ...DNS_SWITCHES, ...Object.keys(TUNING_DEFAULTS)]) {
            if (profile[key] !== undefined) overrides[key] = profile[key];
          }
        }
        profile = Object.assign(profileFromFields(Object.assign({ mode: 'xray' }, fields)), overrides);
        profile.id = p.id || '';
      }
    } catch (e) {
      notice(e.message);
      return;
    }
  }
  // Saved SlowDNS-Xray profiles may still carry mux:true from older builds;
  // the engine ignores it and the editor shows it off.
  if (profile.mode === 'slowdns-xray') profile = { ...profile, mux: false };
  resetEditor();
  draftFromProfile(profile, true);
  fillInputs(profile);
  if (!profile.path) $('path').value = '';
  editingID = profile.id || '';
  if (profile.id) {
    selected = profile.name || '';
    selectedID = profile.id;
  }
  $('editorTitle').textContent = profile.name || 'Edit configuration';
  $('name').value = profile.name || '';
  if ($('modal').open) $('modal').close();
  notice('');
  openEditor();
  if (profile.mode === 'slipstream') {
    notice('This old Slipstream configuration is now SSH with the Slipstream DNS tunnel; add the SSH server details and Save.');
  }
}

// ---------------------------------------------------------------- dialogs

function showDialog(id, title) {
  cancelProfilePings();
  for (const part of ['library', 'guide', 'confirm', 'exportBox']) $(part).hidden = part !== id;
  $('title').textContent = title;
  $('dialogError').hidden = true;
  $('modal').showModal();
  $('modal').scrollTop = 0;
}
function dialogError(error) {
  $('dialogError').textContent = error.message;
  $('dialogError').hidden = false;
}
$('modal').onclose = cancelProfilePings;
$('close').onclick = () => $('modal').close();
$('modal').onclick = (e) => {
  const box = $('modal').getBoundingClientRect();
  if (
    e.target === $('modal') &&
    (e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom)
  )
    $('modal').close();
};
$('help').onclick = () => showDialog('guide', 'Setup guide');
function confirmAction(title, description, action, callback) {
  $('prompt').textContent = description;
  $('accept').textContent = action;
  $('accept').onclick = async () => {
    $('accept').disabled = true;
    try {
      await callback();
    } catch (e) {
      dialogError(e);
    } finally {
      $('accept').disabled = false;
    }
  };
  showDialog('confirm', title);
}
$('quit').onclick = () =>
  confirmAction(
    'Quit Ragnar-Rocket?',
    'This stops the VPN and all sessions. Unsaved settings will be lost.',
    'Quit app',
    async () => {
      await api('quit');
      clearTimeout(timer);
      generation++;
      $('modal').close();
      form.reset();
  dnsType = 'auto';
  $('dnsSettings').open = false;
      saved = [];
      document.body.textContent = '';
      const msg = document.createElement('p');
      msg.className = 'container';
      msg.textContent = 'Ragnar-Rocket has stopped. You can close this window.';
      document.body.append(msg);
      window.close();
    },
  );

// ---------------------------------------------------------------- describe

function linkInfo(link) {
  const text = String(link || '').trim();
  if (!text) return null;
  if (/^vmess:\/\//i.test(text)) {
    try {
      const raw = atob(text.slice(8).split('#')[0].replace(/-/g, '+').replace(/_/g, '/'));
      const v = JSON.parse(raw);
      return { protocol: 'vmess', network: v.net, security: v.tls, host: v.add, port: v.port };
    } catch {
      return { protocol: 'vmess' };
    }
  }
  try {
    const url = new URL(text);
    const q = url.searchParams;
    return {
      protocol: url.protocol.replace(':', '').toLowerCase(),
      network: q.get('type') || '',
      security: q.get('security') || '',
      host: url.hostname,
      port: url.port,
    };
  } catch {
    return null;
  }
}

// describe says what a saved profile actually is: protocol, transport,
// security, and whether it can carry UDP.
function describe(p) {
  const mode = p.mode || '';
  const link = linkInfo(p.link);
  const parts = [];
  let udp = false;
  if (mode === 'xray' || mode.endsWith('-xray')) {
    const protocol = (p.proto || (link && link.protocol) || '').toLowerCase();
    const network = (p.network || (link && link.network) || '').toLowerCase();
    const security = (p.security || (link && link.security) || '').toLowerCase();
    if (mode === 'slowdns-xray') parts.push('SlowDNS');
    if (mode === 'slipstream-xray') parts.push('Slipstream');
    parts.push(protocolLabels[protocol] || 'Xray');
    if (network && network !== 'tcp') parts.push(networkLabels[network] || network.toUpperCase());
    if (p.mux && mode !== 'slowdns-xray') parts.push('MUX');
    if (security === 'tls') parts.push('TLS');
    if (security === 'reality') parts.push('REALITY');
    const nativeUDP = ['vless', 'vmess', 'trojan', 'anytls'].includes(protocol);
    const plugin = /[?&]plugin=/.test(p.link || '');
    const datagram = protocol === 'ss' || protocol === 'shadowsocks' || protocol === 'socks';
    udp = p.udpRelay !== 'off' && !(mode === 'slowdns-xray' || mode === 'slipstream-xray') && (nativeUDP || network === 'kcp' || (datagram && !p.proxy && !plugin));
    if (p.proxy && !nativeUDP) udp = false;
  } else if (mode === 'slipstream') {
    parts.push('Slipstream');
  } else {
    if (mode === 'slowdns') parts.push('SlowDNS');
    if (mode === 'slipstream-ssh') parts.push('Slipstream');
    parts.push('SSH');
    if (mode === 'tls') parts.push('TLS');
    if (mode === 'ws') parts.push('WebSocket');
  }
  return { text: parts.filter(Boolean).join(' / '), udp };
}

// ---------------------------------------------------------------- profiles

function profiles(list) {
  afterProfileList(list);
}

// Every saved profile gets an identity on the page, so both platforms can mark
// which one is in use and pin a learned key into it.
function newProfileId() {
  const bytes = new Uint8Array(6);
  if (window.crypto && window.crypto.getRandomValues) window.crypto.getRandomValues(bytes);
  else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
function latency(el, ms) {
  el.textContent = ms == null ? '—' : ms < 0 ? 'Timeout' : `${ms} ms`;
  el.dataset.tone = ms == null ? '' : ms < 0 || ms >= 400 ? 'red' : ms < 180 ? 'green' : 'amber';
}

let profileRequest = 0, profileBatch;
const pendingPings = new Map();
if (android) window.profilePingReply = (id, ms) => pendingPings.get(id)?.(ms);
function cancelProfilePings() {
  if (!profileBatch) return;
  profileBatch.abort();
  profileBatch = null;
  if (android) api('cancelPings').catch(() => {});
}
async function pingProfile(p, batch) {
  const job = new AbortController();
  const cancel = () => job.abort();
  const timeout = setTimeout(cancel, 7000);
  batch.addEventListener('abort', cancel);
  try {
    if (!android) return await api('pingProfile', p, job.signal);
    const request = ++profileRequest;
    try {
      return await new Promise((resolve, reject) => {
        pendingPings.set(request, resolve);
        job.signal.onabort = () => resolve(-1);
        api('pingProfile', { ...p, request }).catch(reject);
      });
    } finally {
      pendingPings.delete(request);
    }
  } catch {
    return -1;
  } finally {
    batch.removeEventListener('abort', cancel);
    clearTimeout(timeout);
  }
}
async function pingProfiles(rows) {
  if (profileBatch) return;
  profileBatch = new AbortController();
  const { signal } = profileBatch;
  const button = $('pingProfiles');
  button.disabled = true;
  button.textContent = 'Checking…';
  for (const [, result] of rows) {
    latency(result, null);
    result.textContent = 'Queued';
  }
  let next = 0;
  async function worker() {
    while (!signal.aborted && next < rows.length) {
      const [profile, result] = rows[next++];
      result.textContent = 'Pinging…';
      const ms = await pingProfile(profile, signal);
      if (!signal.aborted) latency(result, ms);
    }
  }
  await Promise.all(Array.from({ length: Math.min(rows.length, 4) }, worker));
  if (signal.aborted) return;
  profileBatch = null;
  button.disabled = false;
  button.textContent = 'Ping all profiles';
}
function library() {
  const rows = [];
  $('profileChecks').hidden = !saved.length;
  $('pingProfiles').disabled = false;
  $('pingProfiles').textContent = 'Ping all profiles';
  $('pingProfiles').onclick = () => pingProfiles(rows);
  const list = $('list');
  list.textContent = '';
  if (!saved.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No saved configurations yet. Add one manually or import from your clipboard or a backup file.';
    list.append(empty);
  }
  for (const p of saved) {
    const row = document.createElement('div');
    const open = document.createElement('button');
    open.className = 'openProfile';
    open.textContent = p.name;
    const details = document.createElement('small');
    const summary = describe(p);
    details.textContent = `${summary.text} · ${android ? 'Android VPN' : 'Windows VPN'}`;
    open.append(details);
    open.onclick = () => openProfileObject(p);
    const del = document.createElement('button');
    del.className = 'icon';
    del.setAttribute('aria-label', 'Delete ' + p.name);
    del.append(icon('trash-2'));
    del.onclick = () => deleteProfile(p, true);
    const result = document.createElement('span');
    result.className = 'latency';
    result.setAttribute('aria-label', 'First hop ping for ' + p.name);
    latency(result, null);
    rows.push([p, result]);
    const badge = document.createElement('span');
    badge.className = 'profileBadge';
    badge.textContent = summary.udp ? 'UDP' : 'TCP';
    badge.title = summary.udp ? 'Can carry UDP traffic' : 'TCP only';
    row.className = 'profileRow';
    if (info.active && p.id && p.id === info.active) row.dataset.active = 'true';
    row.append(icon('bookmark'), open, badge, result, del);
    list.append(row);
  }
  showDialog('library', 'Profiles');
}
$('profiles').onclick = library;
$('new').onclick = () => {
  $('modal').close();
  startManual();
};

// Saving from the editor uses the Remarks field as the profile name.
$('save').onclick = async () => {
  if (state !== 'idle' || !editorOpen) return;
  if (!validSessionSettings()) return;
  const p = buildProfile();
  if (!p.name) {
    $('name').focus();
    return notice('Enter a name in Remarks, then Save.');
  }
  p.id = editingID || newProfileId();
  try {
    const list = await api('save', p);
    const savedList = list || [];
    const stored =
      savedList.find((q) => q.id === p.id) ||
      savedList.find((q) => (q.name || '').toLowerCase() === p.name.toLowerCase()) ||
      p;
    selected = stored.name || p.name;
    selectedID = profileKey(stored);
    setTabState(profileFamily(stored));
    profiles(savedList);
    closeEditor();
    notice('Configuration saved.', true);
  } catch (error) {
    notice(error.message);
  }
};

// ---------------------------------------------------------------- import / export

async function readClipboard() {
  if (android) return String(await api('paste')).trim();
  return (await navigator.clipboard.readText()).trim();
}

async function importFromClipboard() {
  $('addChoice').hidden = true;
  $('addConfig').hidden = false;
  let text = '';
  try {
    text = await readClipboard();
  } catch {
    return notice(android ? 'Copy a share link or backup first.' : 'Allow clipboard access or copy a link first, then try again.');
  }
  if (!text) return notice('The clipboard is empty. Copy a share link or backup first.');
  await importText(text, 'clipboard');
}

async function importText(text, source) {
  let res;
  try {
    res = await api('parse', { link: text });
  } catch (error) {
    return notice(error.message);
  }
  const list = res.profiles || [];
  const errors = res.errors || [];
  if (!list.length) return notice(errors[0] || 'Nothing could be imported.');
  if (list.length === 1) {
    await openFields(list[0]);
    notice(`Imported from ${source}. Review it, then Save.`, true);
    return;
  }
  // Multiple entries: merge into saved profiles, skipping exact duplicates and
  // giving a new name to a different server that already uses that name.
  let added = 0, duplicates = 0;
  let current = saved.slice();
  const names = () => current.map((q) => (q.name || '').toLowerCase());
  for (const fields of list) {
    const p = profileFromFields(fields);
    p.name = suggestName(p);
    let base = p.name;
    let existing = current.find((q) => (q.name || '').toLowerCase() === p.name.toLowerCase());
    if (existing && sameSettings(existing, p)) {
      duplicates++;
      continue;
    }
    let n = 2;
    while (names().includes(p.name.toLowerCase())) p.name = `${base} ${n++}`;
    p.id = newProfileId();
    try {
      current = await api('save', p);
      added++;
    } catch (error) {
      errors.push(error.message);
    }
  }
  profiles(current);
  if (added && current.length) {
    const first = current[0];
    selected = first.name || '';
    selectedID = profileKey(first);
    setTab(profileFamily(first));
  }
  if ($('modal').open) $('modal').close();
  const skipped = errors.length ? ` · ${errors.length} skipped` : '';
  notice(`Imported ${added} configuration${added === 1 ? '' : 's'}${duplicates ? ` · ${duplicates} duplicate${duplicates === 1 ? '' : 's'}` : ''}${skipped}.`, true);
}

function openExport(title, hint, data) {
  exportData = data;
  $('exportHint').textContent = hint;
  $('exportCopyLink').hidden = !data.link;
  $('exportText').value = data.link || data.json;
  $('exportNote').textContent = data.link
    ? 'Copy the share link, or copy/save the full JSON which keeps every option including ones a link cannot carry.'
    : 'The backup is a JSON file with every saved configuration. Import it from clipboard or file to restore them.';
  showDialog('exportBox', title);
}
$('exportCopyLink').onclick = async () => {
  if (!exportData) return;
  try {
    await copyText(exportData.link, 'Share link copied.');
  } catch (e) {
    dialogError(e);
  }
};
$('exportCopyJson').onclick = async () => {
  if (!exportData) return;
  try {
    await copyText(exportData.json, 'JSON copied.');
  } catch (e) {
    dialogError(e);
  }
};
$('exportSave').onclick = () => {
  if (!exportData) return;
  try {
    const blob = new Blob([exportData.json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = exportData.filename;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  } catch (e) {
    dialogError(e);
  }
};

async function exportProfile() {
  if (!editorOpen) return;
  if (!validSessionSettings()) return;
  const p = buildProfile();
  p.name = p.name || suggestName(p);
  let link = '';
  try {
    const reply = await api('export', p);
    link = typeof reply === 'string' ? reply : (reply && reply.link) || '';
  } catch (e) {
    notice(e.message);
    return;
  }
  openExport('Export configuration', `Share or back up “${p.name}”.`, {
    link,
    json: JSON.stringify(p, null, 2),
    filename: `ragnar-rocket-${p.name.replace(/[^\w.-]+/g, '-')}.json`,
  });
}

$('shareServer').onclick = async () => {
  if (!editorOpen) return;
  if (!validSessionSettings()) return;
  const p = buildProfile();
  try {
    const reply = await api('export', p);
    const link = typeof reply === 'string' ? reply : (reply && reply.link) || '';
    if (!link) throw Error('This configuration could not be turned into a share link.');
    await copyText(link, 'Share link copied.');
  } catch (e) {
    notice(e.message);
  }
};

$('exportProfile').onclick = exportProfile;

$('exportAll').onclick = () => {
  const backup = { app: 'Ragnar-Rocket', format: 'profiles', version: 1, exportedAt: new Date().toISOString(), profiles: saved };
  openExport('Export all profiles', `${saved.length} saved configuration${saved.length === 1 ? '' : 's'}.`, {
    link: '',
    json: JSON.stringify(backup, null, 2),
    filename: 'ragnar-rocket-backup.json',
  });
};

$('libClipboard').onclick = () => {
  $('modal').close();
  importFromClipboard();
};
$('libFile').onclick = () => $('importFile').click();
$('addFile').onclick = () => $('importFile').click();
$('importFile').onchange = async () => {
  const file = $('importFile').files[0];
  $('importFile').value = '';
  if (!file) return;
  if (file.size > 2 * 1024 * 1024) return notice('Select a file smaller than 2 MB.');
  try {
    const text = await file.text();
    await importText(text, 'file');
  } catch {
    notice('Could not read that file.');
  }
};

// ---------------------------------------------------------------- connectivity

function formatRate(bytes) {
  let index = 0;
  while (bytes >= 1024 && index < 3) {
    index++;
    bytes /= 1024;
  }
  return [bytes.toFixed(index && bytes < 100 ? 1 : 0), ['B/s', 'KB/s', 'MB/s', 'GB/s'][index]];
}
function rate(id, bytes) {
  [$(id).textContent, $(id + 'Unit').textContent] = formatRate(bytes);
}
$('autoPing').onchange = async () => {
  if (state !== 'online') return;
  settingAuto = $('autoPing').disabled = true;
  try {
    await api('autoPing', { autoPing: $('autoPing').checked });
  } catch (e) {
    $('autoPing').checked = !!info.stats.autoPing;
    notice(e.message);
  } finally {
    settingAuto = false;
    if (!busy) refresh();
  }
};
async function pingSessions(id) {
  try {
    await api('ping', { sessions: id });
    notice(id ? `Checking session ${id}…` : 'Checking online sessions…', true);
  } catch (e) {
    notice(e.message);
  }
}
$('pingSessions').onclick = () => pingSessions(0);
const laneRows = new Map();
function laneRow(id) {
  const row = $('laneTemplate').content.firstElementChild.cloneNode(true);
  row.querySelector('strong').textContent = '#' + id;
  const ping = row.querySelector('button');
  ping.onclick = () => pingSessions(id);
  ping.title = 'Ping session ' + id;
  $('lanes').append(row);
  laneRows.set(id, row);
  return row;
}
// Per-resolver stats under a bonded lane: state, round trip, throughput
// and the active share of each independent DNS path.
function renderBondLanes(row, lane) {
  const holder = row.querySelector('.bondLanes');
  if (!holder) return;
  holder.replaceChildren();
  for (const path of lane.dns || []) {
    const chip = document.createElement('span');
    chip.className = 'bondChip';
    chip.dataset.state = path.busy ? 'stalled' : 'active';
    const label = document.createElement('strong');
    label.textContent = path.resolver;
    const detail = document.createElement('span');
    detail.className = 'bondState';
    detail.textContent = !path.samples ? 'Measuring' : path.busy ? 'Congested' : 'Active';
    const metrics = [`EDNS ${path.edns}`, formatRate(path.bytesPerSec).join(' ')];
    if (path.rttMs) metrics.push(`${path.rttMs} ms`);
    if (path.samples) metrics.push(`${path.loss}% failed`);
    chip.append(label, detail, metrics.join(' · '));
    holder.append(chip);
  }
  for (const bond of lane.bond || []) {
    const chip = document.createElement('span');
    chip.className = 'bondChip';
    chip.dataset.state = bond.state || 'idle';
    chip.innerHTML = '';
    const label = document.createElement('strong');
    label.textContent = bond.label || '';
    const detail = document.createElement('span');
    detail.className = 'bondState';
    detail.textContent = bond.state || 'idle';
    chip.append(label, detail);
    const parts = [];
    if (bond.rttMs > 0) parts.push(`${bond.rttMs} ms`);
    if (bond.ackBps > 0) parts.push(formatRate(bond.ackBps).join(' '));
    if (bond.share > 0) parts.push(`${Math.round(bond.share * 100)}%`);
    if (parts.length) {
      const text = document.createElement('span');
      text.textContent = parts.join(' · ');
      chip.append(text);
    }
    holder.append(chip);
  }
}

function renderLanes(s, online, speed) {
  const stats = s.stats;
  $('sessionStatus').hidden = $('lanes').hidden = $('onlineControls').hidden = !online;
  $('pingSessions').disabled = !stats.online;
  if (online) {
    if (!settingAuto) $('autoPing').checked = stats.autoPing;
    const status = `${modeNames[s.mode] || (s.mode || '')} · ${stats.online}/${s.sessions} online${stats.standby ? ` · ${stats.standby} standby` : ''}${stats.reconnecting ? ` · ${stats.reconnecting} reconnecting` : ''}`;
    if ($('sessionStatus').textContent !== status) $('sessionStatus').textContent = status;
    for (const lane of stats.lanes || []) {
      const row = laneRows.get(lane.id) || laneRow(lane.id);
      const before = last?.lanes.get(lane.id);
      row.dataset.state = lane.state;
      const laneState = String(lane.state || 'standby');
      const stateText = laneState === 'standby' ? 'Standby' : laneState[0].toUpperCase() + laneState.slice(1);
      row.querySelector('.laneState').textContent = stateText;
      row.querySelector('.laneResolver').textContent = lane.resolver || '';
      row.querySelector('.laneDown').textContent = formatRate(speed('down', lane, before)).join(' ');
      row.querySelector('.laneUp').textContent = formatRate(speed('up', lane, before)).join(' ');
      renderBondLanes(row, lane);
      const result = row.querySelector('.latency');
      latency(result, lane.pingMs);
      const ping = row.querySelector('button');
      ping.disabled = lane.state !== 'online';
      ping.setAttribute('aria-label', `Ping session ${lane.id}, ${result.textContent}`);
    }
  }
  for (const [id, row] of laneRows) {
    if (!online || !(s.stats.lanes || []).some((lane) => lane.id === id)) {
      row.remove();
      laneRows.delete(id);
    }
  }
  return new Map((s.stats.lanes || []).map((lane) => [lane.id, lane]));
}

function render(s) {
  info = s;
  state = s.state;
  document.body.dataset.state = state;
  if (s.active && s.active !== activeID) {
    activeID = s.active;
    const act = saved.find((p) => p.id === s.active);
    if (act) {
      selected = act.name || '';
      selectedID = profileKey(act);
      const family = profileFamily(act);
      if (family !== activeTab) setTabState(family);
      renderConfigList();
    }
  }
  const idle = state === 'idle',
    online = state === 'online';
  $('state').textContent = {
    idle: 'Disconnected',
    starting: 'Connecting…',
    online: s.stats.online ? 'VPN running' : s.stats.reconnecting ? 'Reconnecting…' : 'Connecting…',
    stopping: 'Disconnecting…',
  }[state];
  $('action').textContent = {
    idle: 'Connect',
    starting: 'Cancel',
    online: 'Disconnect',
    stopping: 'Stopping…',
  }[state];
  $('version').textContent = 'v' + s.version;
  $('timer').textContent = [
    Math.floor(s.seconds / 3600),
    Math.floor(s.seconds / 60) % 60,
    s.seconds % 60,
  ]
    .map((n) => String(n).padStart(2, '0'))
    .join(':');
  $('autoPing').disabled = settingAuto || !online;
  const learned = (s.stats.lanes || []).map((lane) => lane.hostKey).find(Boolean) || '';
  const activeProfile = saved.find((p) => p.id && p.id === s.active) || chosenProfile();
  const unpinned = !(activeProfile && (activeProfile.fingerprint || '').trim());
  $('hostKeyNote').hidden = !(online && learned && unpinned);
  if (learned) {
    $('pinHostKey').dataset.key = learned;
    $('hostKeyText').textContent = `This server presented ${learned}. Pin it so a different key is refused next time.`;
  }
  if (online || state === 'starting' || state === 'stopping') {
    const active = saved.find((p) => p.id && p.id === s.active);
    $('route').textContent = active ? `${active.name} · ${describe(active).text}` : modeNames[s.mode] || s.mode || '';
  } else {
    updateRouteText();
  }
  const now = performance.now();
  const speed = (key, current, previous) =>
    online && previous ? Math.max(0, (1000 * (current[key] - previous[key])) / Math.max(1, now - last.time)) : 0;
  for (const key of ['down', 'up']) rate(key, speed(key, s.stats, last));
  const lanes = renderLanes(s, online, speed);
  last = online ? { time: now, ...s.stats, lanes } : null;
  $('activity').textContent = online
    ? `${s.stats.active} active flow${s.stats.active === 1 ? '' : 's'}`
    : android
      ? 'Android'
      : s.admin
        ? 'Administrator'
        : 'Standard user';
  if (s.error && knownError !== s.error) notice(s.error);
  knownError = s.error;
  refreshLayout();
}

async function refresh() {
  const seq = ++generation;
  clearTimeout(timer);
  let delay = ['starting', 'stopping'].includes(state) ? 300 : 1000;
  let status = null;
  let failure = null;
  try {
    status = await api('status');
  } catch (e) {
    failure = e;
  }
  if (seq !== generation) return;
  if (!failure) {
    statusFailures = 0;
    try {
      if (state === 'lost') notice('');
      render(status);
    } catch (e) {
      // A dashboard rendering bug is not a stopped app: keep the last state
      // and show the real error instead of "App unavailable".
      console.error('Ragnar-Rocket dashboard error', e);
      notice('Dashboard error: ' + (e && e.message ? e.message : String(e)));
      if ((token || android) && seq === generation) timer = setTimeout(refresh, delay);
      return;
    }
  } else {
    statusFailures += 1;
    // The tunnel swaps routes while connecting; a brief fetch or timeout blip
    // is not a stopped app. Only show "App unavailable" after several
    // consecutive failures so the dashboard does not panic mid-connect.
    const blip =
      statusFailures < 3 &&
      (failure instanceof TypeError || failure.name === 'TimeoutError' || failure.name === 'AbortError');
    if (blip) {
      delay = 350;
    } else {
      state = 'lost';
      document.body.dataset.state = state;
      last = null;
      rate('up', 0);
      rate('down', 0);
      $('activity').textContent = 'Connection status unknown';
      $('sessionStatus').hidden = $('lanes').hidden = $('onlineControls').hidden = true;
      $('autoPing').disabled = true;
      $('state').textContent = 'App unavailable';
      $('power').disabled = $('options').disabled = $('save').disabled = $('profiles').disabled = true;
      $('action').textContent = 'Offline';
      notice(
        failure instanceof TypeError
          ? 'Cannot reach the local app. Reopen Ragnar-Rocket if it has stopped.'
          : (failure && failure.message) || 'The local app did not answer.',
      );
    }
  }
  if ((token || android) && seq === generation) timer = setTimeout(refresh, delay);
}

form.onsubmit = async (e) => {
  e.preventDefault();
  if (busy || !['idle', 'starting', 'online'].includes(state)) return;
  const connecting = state === 'idle';
  const p = connecting ? chosenProfile() : {};
  if (connecting && !p) return notice('Select a configuration first, or add one.');
  busy = true;
  ++generation;
  clearTimeout(timer);
  notice('');
  $('autoPing').disabled = $('power').disabled = $('options').disabled = $('profiles').disabled = $('save').disabled = true;
  try {
    await api(connecting ? 'connect' : 'disconnect', p);
    knownError = '';
  } catch (error) {
    notice(error.message);
  } finally {
    busy = false;
    refresh();
  }
};

// ---------------------------------------------------------------- events

function reveal(button, visible) {
  const field = button.dataset.reveal;
  $(field).type = visible ? 'text' : 'password';
  button.setAttribute('aria-label', (visible ? 'Hide ' : 'Show ') + field);
  button.textContent = '';
  button.append(icon(visible ? 'eye-off' : 'eye'));
}
document.querySelectorAll('[data-reveal]').forEach((button) => {
  button.onclick = () => reveal(button, $(button.dataset.reveal).type === 'password');
});

$('addConfig').onclick = () => {
  $('addChoice').hidden = false;
  $('addConfig').hidden = true;
};
$('addCancel').onclick = () => {
  $('addChoice').hidden = true;
  $('addConfig').hidden = false;
};
$('addManual').onclick = startManual;
$('addClipboard').onclick = importFromClipboard;

$('tabXray').onclick = () => setTab('xray');
$('tabSsh').onclick = () => setTab('ssh');
$('tabOpenVPN').onclick = () => setTab('openvpn');
async function openVPN(action) {
  if (editingLocked()) return;
  busy = true;
  refreshLayout();
  notice('');
  try {
    await api(action, {}, new AbortController().signal);
  } catch (error) {
    notice(error.message);
  } finally {
    busy = false;
    refreshLayout();
  }
}
$('openOpenVPN').onclick = () => openVPN('openOpenVPN');
$('importOpenVPN').onclick = () => openVPN('importOpenVPN');

$('editorBack').onclick = () => {
  closeEditor();
  notice('');
};
$('editorDialog').onclose = () => {
  if (editorOpen) {
    editorOpen = false;
    editingID = '';
    refreshLayout();
    updateRouteText();
  }
};
$('transportBack').onclick = () => showScreen('main');
$('tlsBack').onclick = () => showScreen('main');

$('typeRow').onclick = () =>
  openPicker(
    'Type',
    TYPE_ORDER.map((key) => ({ value: key, label: TYPES[key].label, sub: TYPES[key].sub })),
    draft.type,
    (value) => {
      const before = TYPES[draft.type].family;
      const after = TYPES[value].family;
      draft.type = value;
      if (before !== after) {
        draft.transport = after === 'xray' ? 'websocket' : 'direct';
        draft.dnsTunnel = 'none';
        draft.tls = 'none';
        draft.sshTransport = 'direct';
        draft.sshTls = 'off';
      }
      renderSummary();
    },
  );

$('transportRow').onclick = () => {
  showScreen('transport');
};
$('transportRowSsh').onclick = () => showScreen('transport');
$('tlsRow').onclick = () => showScreen('tls');
$('udpRow').onclick = () =>
  openPicker('UDP Relay', UDP_OPTIONS, draft.udpRelay, (value) => {
    draft.udpRelay = value;
    renderSummary();
  });
$('trNameRow').onclick = () =>
  openPicker('Transport', TRANSPORTS, draft.transport, (value) => {
    draft.transport = value;
    if (value === 'mkcp' && !draft.headerType) draft.headerType = 'none';
    renderSummary();
  });
$('resolverTypeRow').onclick = () => openPicker('DNS transport', DNS_TYPES, dnsType, value => {
  dnsType = value;
  renderSummary();
});
for (const key of DNS_SWITCHES) $(key).onchange = renderSummary;
$('quickPoll').onclick = () => {
  $('adaptivePoll').checked = false;
  $('pollMs').value = 120;
  $('pollMaxMs').value = 1000;
  $('pollBurst').value = 16;
};
$('resetDNS').onclick = () => {
  for (const [key, value] of Object.entries(TUNING_DEFAULTS)) $(key).value = value;
  for (const key of ['autoEdns', 'adaptivePoll', 'rankDns']) $(key).checked = false;
  renderSummary();
};
$('sessionModeRow').onclick = () =>
  openPicker('Session mode', SESSION_MODES, draft.sessionMode, (value) => {
    draft.sessionMode = value;
    renderSummary();
  });
$('bond').onchange = renderSummary;
$('dnsTunnelRow').onclick = () =>
  openPicker('SlowDNS / Slipstream', DNS_TUNNELS, draft.dnsTunnel, (value) => {
    const previous = draft.dnsTunnel;
    draft.dnsTunnel = value;
    // Offer the sensible SlowDNS default when switching from another mode
    // while the session count is still the untouched default.
    if (value === 'slowdns' && previous !== 'slowdns' && toInt($('sessions').value, DEFAULT_SESSIONS) === DEFAULT_SESSIONS) {
      adjust(SLOWDNS_SESSIONS);
    }
    renderSummary();
  });
$('sshTrNameRow').onclick = () =>
  openPicker('Transport', SSH_TRANSPORTS, draft.sshTransport, (value) => {
    draft.sshTransport = value;
    renderSummary();
  });
$('sshSsl').onchange = () => {
  draft.sshTls = $('sshSsl').checked ? 'on' : 'off';
  renderSummary();
};
$('proxyAuth').onchange = () => {
  $('proxyAuthFields').hidden = !$('proxyAuth').checked;
  updateHints();
};
$('trXhttpModeRow').onclick = () =>
  openPicker('XHTTP mode', XHTTP_MODES, draft.xhttpMode, (value) => {
    draft.xhttpMode = value;
    renderSummary();
  });
$('trHeaderTypeRow').onclick = () =>
  openPicker('Header Type', HEADER_TYPES, draft.headerType, (value) => {
    draft.headerType = value;
    renderSummary();
  });
$('fragmentRow').onclick = () =>
  openPicker('Fragment', FRAGMENT_OPTIONS, draft.fragment, (value) => {
    draft.fragment = value;
    renderSummary();
  });

$('tlsOn').onchange = () => {
  if ($('tlsOn').checked) draft.tls = draft.tls === 'reality' ? 'reality' : 'tls';
  else draft.tls = 'none';
  renderSummary();
};
$('realityOn').onchange = () => {
  if ($('realityOn').checked) {
    $('tlsOn').checked = true;
    draft.tls = 'reality';
  } else draft.tls = 'tls';
  renderSummary();
};

$('certFile').onchange = async () => {
  const file = $('certFile').files[0];
  $('certFile').value = '';
  if (!file) return;
  if (file.size > 32000) return notice('Select a certificate smaller than 32 KB.');
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    $('cert').value = bytes[0] === 48 ? btoa(String.fromCharCode(...bytes)) : new TextDecoder().decode(bytes).trim();
  } catch {
    notice('Could not open this certificate. Paste its contents instead.');
  }
};

function adjust(value, fromInput = false) {
  const n = Math.min(32, Math.max(1, Math.round(toInt(value, 1)) || 1));
  if (!fromInput) $('sessions').value = n;
  $('slider').value = n;
  $('slider').style.setProperty('--position', ((n - 1) * 100) / 31 + '%');
  $('minus').disabled = n === 1;
  $('plus').disabled = n === 32;
}
$('slider').oninput = () => adjust($('slider').value);
$('sessions').oninput = () => adjust($('sessions').value, true);
$('sessions').onchange = () => adjust($('sessions').value);
$('minus').onclick = () => adjust(toInt($('sessions').value, 1) - 1);
$('plus').onclick = () => adjust(toInt($('sessions').value, 1) + 1);

for (const id of ['proxy', 'extra']) $(id).oninput = updateHints;
$('resolver').oninput = renderSummary;

$('pinHostKey').onclick = async () => {
  const key = $('pinHostKey').dataset.key;
  if (!key) return;
  $('hostKeyNote').hidden = true;
  const profile = saved.find((p) => p.id && p.id === (info.active || selectedID)) || chosenProfile();
  if (!profile) return notice('Connect the profile and pin the key after saving it.');
  try {
    profiles(await api('save', { ...profile, fingerprint: key }));
    notice('Key pinned to this profile.', true);
  } catch (error) {
    notice(error.message);
  }
};

if (android) {
  $('guideTitle').textContent = 'Connect your device';
  $('routeGuide').textContent =
    'The Android VPN routes traffic from every app through Ragnar-Rocket. Allow the system request when you connect; you can leave the dashboard and disconnect from the notification.';
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && !busy && (token || android)) refresh();
});

(async function init() {
  adjust($('sessions').value);
  setTabState(activeTab);
  renderSummary();
  renderConfigList();
  refreshLayout();
  updateRouteText();
  if (token) {
    try {
      profiles(await api('profiles'));
      const chosen = chosenProfile();
      if (chosen && profileFamily(chosen) !== activeTab) setTab(profileFamily(chosen));
    } catch (e) {
      notice(e.message);
    }
  }
  refresh();
})();
