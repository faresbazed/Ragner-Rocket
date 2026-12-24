'use strict';

const $ = (id) => document.getElementById(id);
const android = window.RocketAndroid;
const token = android || location.hash.slice(1);
history.replaceState(null, '', location.pathname);
const form = $('setup');
const transports = {
  xray: { xray: 'Direct', 'slowdns-xray': 'SlowDNS + Xray', 'slipstream-xray': 'Slipstream + Xray' },
  ssh: { ssh: 'Direct', tls: 'SSL / TLS', ws: 'WebSocket', slowdns: 'SlowDNS', 'slipstream-ssh': 'Slipstream + SSH' },
  local: { slipstream: 'Slipstream', local: 'Local endpoints' },
};
const protocolNames = { xray: 'Xray', ssh: 'SSH', local: 'SOCKS5' };
const names = Object.assign({}, ...Object.values(transports));
const remembered = { xray: 'xray', ssh: 'ssh', local: 'slipstream' };
let state = 'loading',
  info = {},
  saved = [],
  selected = '',
  selectedID = '',
  last = null,
  knownError = '',
  busy = false,
  generation = 0,
  timer,
  noticeTimer;

function icon(name) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  const use = document.createElementNS(ns, 'use');
  use.setAttribute('href', 'icons.svg#' + name);
  svg.setAttribute('aria-hidden', 'true');
  svg.append(use);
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
  if (success) noticeTimer = setTimeout(() => ($('notice').hidden = true), 3000);
}
$('dismiss').onclick = () => notice('');
async function api(op, data = {}, signal) {
  if (android) {
    const reply = JSON.parse(android.call(op, JSON.stringify(data)));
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
function showDialog(id, title) {
  cancelProfilePings();
  for (const part of ['library', 'saveForm', 'guide', 'confirm']) $(part).hidden = part !== id;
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
$('sessionHelp').onclick = $('help').onclick = () => showDialog('guide', 'Setup guide');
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
    'This closes the local proxy and stops all sessions. Unsaved settings will be lost.',
    'Quit app',
    async () => {
      await api('quit');
      clearTimeout(timer);
      generation++;
      $('modal').close();
      form.reset();
      saved = [];
      document.body.textContent = '';
      const msg = document.createElement('p');
      msg.className = 'container';
      msg.textContent = 'Ragnar-Rocket has stopped. You can close this window.';
      document.body.append(msg);
      window.close();
    },
  );

// linkInfo reads the parts of a share link the list needs, so a profile saved
// as a link describes itself too.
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
const protocolLabels = {
  vless: 'VLESS',
  vmess: 'VMess',
  trojan: 'Trojan',
  ss: 'Shadowsocks',
  shadowsocks: 'Shadowsocks',
  socks: 'SOCKS5',
  http: 'HTTP',
  anytls: 'AnyTLS',
};
const networkLabels = {
  ws: 'WebSocket',
  tcp: 'TCP',
  grpc: 'gRPC',
  xhttp: 'XHTTP',
  splithttp: 'XHTTP',
  httpupgrade: 'HTTPUpgrade',
  kcp: 'mKCP',
};
// importLink reads a share link into the editable fields. It runs on the page
// rather than through the app so Windows and Android import identically.
function importLink(text) {
  const link = String(text || '').trim();
  if (!link) throw Error('Copy a share link first, then press Fill from link.');
  if (/^vmess:\/\//i.test(link)) {
    let v;
    try {
      v = JSON.parse(atob(link.slice(8).split('#')[0].replace(/-/g, '+').replace(/_/g, '/')));
    } catch {
      throw Error('That VMess link is not readable.');
    }
    const network = (v.net || 'tcp').toLowerCase();
    return {
      proto: 'vmess',
      serverHost: v.add || '',
      serverPort: Number(v.port) || 443,
      uuid: v.id || '',
      network,
      path: v.path || '/',
      hostHeader: v.host || '',
      sni: v.sni || '',
      security: (v.tls || 'none').toLowerCase(),
      alpn: v.alpn || '',
      fp: v.fp || '',
      flow: '',
      encryption: '',
      serviceName: network === 'grpc' ? v.path || '' : '',
      pbk: '',
      sid: '',
      spx: '',
      allowInsecure: false,
    };
  }
  let url;
  try {
    url = new URL(link);
  } catch {
    throw Error('That does not look like a share link.');
  }
  const scheme = url.protocol.replace(':', '').toLowerCase();
  if (!['vless', 'trojan', 'ss', 'socks', 'http'].includes(scheme)) {
    throw Error('Use a vless, vmess, trojan, ss, socks or http link.');
  }
  const q = url.searchParams;
  let path = q.get('path') || '/';
  if (/^%2f/i.test(path)) {
    try {
      path = decodeURIComponent(path);
    } catch {
      path = '/';
    }
  }
  const security = (q.get('security') || (scheme === 'trojan' ? 'tls' : 'none')).toLowerCase();
  let uuid = url.username ? decodeURIComponent(url.username) : '';
  if (scheme === 'ss') {
    try {
      uuid = atob(uuid.replace(/-/g, '+').replace(/_/g, '/'));
    } catch {
      uuid = url.username ? decodeURIComponent(url.username) : '';
    }
  }
  const insecure = q.has('allowInsecure')
    ? q.get('allowInsecure') === '' || /^(1|true|yes|on)$/i.test(q.get('allowInsecure'))
    : q.has('insecure');
  return {
    proto: scheme,
    serverHost: url.hostname,
    serverPort: Number(url.port) || (security === 'tls' ? 443 : 80),
    uuid,
    network: (q.get('type') || 'tcp').toLowerCase(),
    path,
    hostHeader: q.get('host') || url.hostname,
    sni: q.get('sni') || '',
    security,
    alpn: q.get('alpn') || '',
    fp: q.get('fp') || '',
    flow: q.get('flow') || '',
    encryption: q.get('encryption') || '',
    serviceName: q.get('serviceName') || '',
    pbk: q.get('pbk') || '',
    sid: q.get('sid') || '',
    spx: q.get('spx') || '',
    allowInsecure: insecure,
  };
}

// describe says what a saved profile actually is, in the same shape on both
// platforms: protocol, transport, security, and whether it can carry UDP.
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
    if (p.mux) parts.push('MUX');
    if (security === 'tls') parts.push('TLS');
    if (security === 'reality') parts.push('REALITY');
    const nativeUDP = ['vless', 'vmess', 'trojan', 'anytls'].includes(protocol);
    const plugin = /[?&]plugin=/.test(p.link || '');
    const datagram = protocol === 'ss' || protocol === 'shadowsocks' || protocol === 'socks';
    udp = nativeUDP || network === 'kcp' || (datagram && !p.proxy && !plugin);
    if (p.proxy && !nativeUDP) udp = false;
    if (mode === 'slowdns-xray' || mode === 'slipstream-xray') udp = false;
  } else if (mode === 'local') {
    parts.push('SOCKS5 endpoints');
    udp = true;
  } else {
    if (mode === 'slowdns') parts.push('SlowDNS');
    if (mode === 'slipstream' || mode === 'slipstream-ssh') parts.push('Slipstream');
    parts.push('SSH');
    if (mode === 'tls') parts.push('TLS');
    if (mode === 'ws') parts.push('WebSocket');
  }
  return { text: parts.filter(Boolean).join(' / '), udp };
}

function routeName(mode) {
  if (mode.endsWith('-xray')) return names[mode];
  const kind = Object.keys(transports).find((key) => Object.prototype.hasOwnProperty.call(transports[key], mode));
  return `${protocolNames[kind]} · ${names[mode]}`;
}
const radio = (name) => form.elements.namedItem(name);
function modes(mode) {
  const kind = radio('protocol').value;
  const options = Object.entries(transports[kind]).map(([id, label]) => new Option(label, id));
  $('transport').options.length = 0;
  for (const option of options) $('transport').add(option);
  $('transport').value = mode || remembered[kind];
  configure();
}
function display(id, visible) {
  $(id).hidden = !visible;
}
function configure() {
  const mode = $('transport').value;
  const slow = mode.startsWith('slowdns'),
    slip = mode.startsWith('slipstream');
  const xr = mode.includes('xray'),
    local = mode === 'local',
    ssh = slow || mode === 'slipstream-ssh' || (!xr && !local && !slip);
  remembered[radio('protocol').value] = mode;
  display('linkRow', xr);
  display('manualRow', xr);
  display('dnsRows', slow || slip);
  display('keyRow', slow);
  display('certRow', slip);
  display('sshRows', ssh);
  display('tlsRow', ssh && !slow);
  display('hostRow', !slow);
  display('slowNote', slow);
  display('sniRow', xr || (ssh && !slow));
  display('endpointsRow', local);
  display('sessionRow', !local);
  display('muxRow', xr);
  display('payloadRow', xr || (ssh && !slow));
  display('proxyRow', !local);
  $('domainLabel').textContent = slow ? 'SlowDNS domain' : 'Slipstream domain';
  $('resolver').placeholder = slow ? 'IP:port or HTTPS URL' : 'Resolver IP:port';
  $('payload').placeholder = xr
    ? 'X-Header: value'
    : `GET /ragnar-sshws${mode === 'ws' ? 'f' : ''} HTTP/1.1\nHost: [host]`;
  $('payloadHint').textContent = xr
    ? 'WebSocket or XHTTP links. Enter headers or one GET request for the configured host.'
    : 'One HTTP Upgrade request or headers. Supports [host], [port] and [crlf]. Leave blank for the default handshake.';
  if (local) radio('routing').value = 'proxy';
  document.querySelector('input[value="vpn"]').disabled = local;
  if (state === 'idle' || state === 'loading') $('route').textContent = routeName(mode);
  updateRouting();
}
function updateRouting() {
  const vpn = info.port ? info.vpn : radio('routing').value === 'vpn';
  const mode = info.mode || $('transport').value;
  const link = $('link').value.trim().toLowerCase();
  const nativeUDP = /^(socks|ss):/.test(link);
  const preview = mode === 'local' || (mode === 'xray' && !link.startsWith('http:') &&
    !(nativeUDP && $('proxy').value.trim()) && !(/^ss:/.test(link) && /[?&]plugin=.+/.test(link)));
  const udp = info.state === 'online' ? info.stats.udpEnabled : preview;
  const hint = $('udpHint');
  const message = udp
    ? mode === 'local' ? 'TCP + UDP · The local SOCKS5 endpoint must support UDP ASSOCIATE.'
      : 'TCP + UDP · Calls and QUIC require a UDP-capable Xray or SOCKS5 exit.'
    : mode === 'xray' ? 'TCP only · This Xray link or upstream proxy cannot carry UDP.'
      : 'TCP only · SSH and DNS tunnels cannot carry UDP calls or QUIC, even with Xray.';
  if (hint.textContent !== message) hint.textContent = message;
  hint.classList.toggle('limited', !udp);
  $('routingHint').textContent = vpn
    ? android || info.admin ? 'VPN intercepts DNS and blocks port 853.'
      : 'Exit and run as administrator to route Windows traffic.'
    : mode === 'local' ? 'External endpoints work in local proxy mode only.'
      : 'Set apps to use the local SOCKS5 address.';
  $('address').textContent = `127.0.0.1:${info.port || $('port').value || '—'}`;
  $('listenerMode').textContent = (info.port ? info.vpn : vpn) ? 'VPN + SOCKS5' : 'SOCKS5';
}
radio('protocol').forEach(
  (el) =>
    (el.onchange = () => {
      for (const id of ['sni', 'payload', 'proxy', 'privateKey', 'keyPassphrase']) $(id).value = '';
      modes();
    }),
);
radio('routing').forEach((el) => (el.onchange = updateRouting));
$('transport').onchange = () => {
  if (radio('protocol').value === 'ssh') {
    $('sni').value = '';
    $('payload').value = '';
  }
  configure();
};
for (const id of ['port', 'link', 'proxy']) $(id).oninput = updateRouting;
function adjust(value, fromInput = false) {
  const n = Math.min(32, Math.max(1, Math.round(Number(value)) || 1));
  if (!fromInput) $('sessions').value = n;
  $('slider').value = n;
  $('slider').style.setProperty('--position', ((n - 1) * 100) / 31 + '%');
  $('minus').disabled = n === 1;
  $('plus').disabled = n === 32;
}
$('slider').oninput = () => adjust($('slider').value);
$('sessions').oninput = () => adjust($('sessions').value, true);
$('sessions').onchange = () => adjust($('sessions').value);
$('minus').onclick = () => adjust(Number($('sessions').value) - 1);
$('plus').onclick = () => adjust(Number($('sessions').value) + 1);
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
// Pinning writes the learned key into the saved profile straight away, since
// the form is hidden while a connection is up.
$('pinHostKey').onclick = async () => {
  const key = $('pinHostKey').dataset.key;
  if (!key) return;
  $('fingerprint').value = key;
  $('hostKeyNote').hidden = true;
  const profile = saved.find((p) => p.id && p.id === selectedID);
  if (!profile) return notice('Key filled in. Save the profile to keep it.', true);
  try {
    profiles(await api('save', { ...profile, fingerprint: key }));
    notice('Key pinned to this profile.', true);
  } catch (error) {
    notice(error.message);
  }
};
$('paste').onclick = async () => {
  try {
    const text = (android ? await api('paste') : await navigator.clipboard.readText()).trim();
    if (!$('options').disabled && !$('linkRow').hidden) {
      $('link').value = text;
      updateRouting();
      $('link').focus();
    }
  } catch {
    $('link').focus();
    notice(android ? 'Touch and hold the link field to paste.' : 'Press Ctrl+V in the share link field to paste.');
  }
};
$('copy').onclick = async () => {
  try {
    if (android) await api('copy', { address: $('address').textContent });
    else await navigator.clipboard.writeText($('address').textContent);
    notice('Local address copied.', true);
  } catch {
    notice('Copy this SOCKS5 address: ' + $('address').textContent);
  }
};
$('certFile').onchange = async () => {
  const file = $('certFile').files[0];
  $('certFile').value = '';
  if (!file) return;
  if (file.size > 32000) return notice('Select a certificate smaller than 32 KB.');
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if ($('options').disabled || $('certRow').hidden) return;
    $('cert').value =
      bytes[0] === 48 ? btoa(String.fromCharCode(...bytes)) : new TextDecoder().decode(bytes).trim();
  } catch {
    notice('Could not open this certificate. Paste its contents instead.');
  }
};

function collect(check) {
  const p = { mode: $('transport').value, vpn: radio('routing').value === 'vpn', name: selected };
  for (const el of form.querySelectorAll('input[id], textarea, select[id]')) {
    if (el.closest('[hidden]') || el.type === 'file' || el.type === 'range' || el.id === 'transport')
      continue;
    if (el.type === 'checkbox') {
      p[el.id] = el.checked;
      continue;
    }
    const raw = ['password', 'keyPassphrase'].includes(el.id) ? el.value : el.value.trim();
    if ((check || el.type === 'number') && (!el.checkValidity() || (el.required && !raw))) {
      if (el.closest('details')) $('advanced').open = true;
      el.focus();
      const label = form.querySelector(`label[for="${el.id}"]`).textContent.trim();
      notice(`${label}: ${el.validationMessage || 'Please fill out this field.'}`);
      return;
    }
    p[el.id] = el.type === 'number' ? Number(raw) : raw;
  }
  if (p.mode === 'local') {
    p.endpoints = p.endpoints
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    p.sessions = p.endpoints.length;
    if (check && (p.sessions < 1 || p.sessions > 32)) {
      notice('Enter between 1 and 32 endpoints.');
      return;
    }
  }
  return p;
}
// fill writes a profile's fields into the form without touching the mode, so
// an imported link lands in the same fields a manual entry would use.
function fill(p) {
  for (const [key, value] of Object.entries(p)) {
    const el = $(key);
    if (!el || el.type === 'file' || el.type === 'range') continue;
    if (el.type === 'checkbox') {
      el.checked = !!value;
      continue;
    }
    el.value = Array.isArray(value) ? value.join('\n') : value;
  }
  updateRouting();
}
$('import').onclick = async () => {
  let text = '';
  try {
    text = (android ? await api('paste') : await navigator.clipboard.readText()).trim();
  } catch {
    text = '';
  }
  if (!text) text = $('link').value.trim();
  if (!text) {
    $('link').focus();
    return notice('Copy a share link first, then press Fill from link.');
  }
  try {
    $('link').value = text;
    fill(importLink(text));
    $('manual').open = true;
    notice('Details filled in. Check them, then Connect or Save profile.', true);
  } catch (error) {
    notice(error.message);
  }
};
function load(p = {}) {
  form.reset();
  selected = p.name || '';
  selectedID = p.id || '';
  $('heading').textContent = selected || 'Connection setup';
  document.querySelectorAll('[data-reveal]').forEach((button) => reveal(button, false));
  if (p.mode) {
    radio('protocol').value = Object.keys(transports).find((k) => Object.prototype.hasOwnProperty.call(transports[k], p.mode));
    radio('routing').value = p.vpn ? 'vpn' : 'proxy';
    for (const el of form.querySelectorAll('input[id], textarea, select[id]')) {
      if (el.id === 'transport') continue;
      if (el.type === 'checkbox') {
        el.checked = !!p[el.id];
        continue;
      }
      if (el.type === 'file' || !p[el.id]) continue;
      el.value = el.id === 'endpoints' ? p.endpoints.join('\n') : p[el.id];
    }
  } else {
    Object.assign(remembered, { xray: 'xray', ssh: 'ssh', local: 'slipstream' });
  }
  $('advanced').open = false;
  modes(p.mode);
  adjust(p.sessions || 1);
  $('modal').close();
  notice('');
}
// Every saved profile gets an identity on the page, so both platforms can mark
// which one is in use and pin a learned key into it.
function newProfileId() {
  const bytes = new Uint8Array(6);
  if (window.crypto && window.crypto.getRandomValues) window.crypto.getRandomValues(bytes);
  else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
function profiles(list) {
  saved = list || [];
  $('count').textContent = saved.length;
  $('count').hidden = !saved.length;
}
function latency(el, ms) {
  el.textContent = ms == null ? '—' : ms < 0 ? 'Timeout' : `${ms} ms`;
  el.dataset.tone = ms == null ? '' : ms < 0 || ms >= 400 ? 'red' : ms < 180 ? 'green' : 'amber';
}

// Android invokes the callback by numeric ID. Timed-out or cancelled jobs must
// never update a new profile list, even after closing and immediately reopening it.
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
    empty.textContent = 'No saved profiles yet. Use Save profile to keep your settings on this device.';
    list.append(empty);
  }
  for (const p of saved) {
    const row = document.createElement('div');
    const open = document.createElement('button');
    open.className = 'openProfile';
    open.textContent = p.name;
    const details = document.createElement('small');
    const summary = describe(p);
    details.textContent = `${summary.text} · ${p.vpn ? (android ? 'Android VPN' : 'Windows VPN') : 'Local proxy'}`;
    open.append(details);
    open.onclick = () => load(p);
    const del = document.createElement('button');
    del.className = 'icon';
    del.setAttribute('aria-label', 'Delete ' + p.name);
    del.append(icon('trash-2'));
    del.onclick = () =>
      confirmAction(
        'Delete profile?',
        `Remove “${p.name}” from this device?`,
        'Delete profile',
        async () => {
          profiles(await api('delete', { id: p.id, name: p.name }));
          if (selected === p.name) {
            selected = '';
            selectedID = '';
            $('heading').textContent = 'Connection setup';
          }
          library();
        },
      );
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
$('new').onclick = () => load();
function saveLabel() {
  $('saveButton').textContent = saved.some(
    (p) => p.name.toLowerCase() === $('name').value.trim().toLowerCase(),
  )
    ? 'Update profile'
    : 'Save profile';
}
$('save').onclick = () => {
  if (!collect(false)) return;
  $('name').value = selected;
  saveLabel();
  showDialog('saveForm', 'Save profile');
  $('name').focus();
};
$('name').oninput = saveLabel;
$('saveForm').onsubmit = async (e) => {
  e.preventDefault();
  const p = collect(false);
  if (!p) return;
  p.name = $('name').value.trim();
  p.id = selectedID || newProfileId();
  $('saveButton').disabled = true;
  try {
    const list = await api('save', p);
    profiles(list);
    selected = p.name;
    selectedID = (list.find((q) => q.name === p.name) || {}).id || selectedID;
    $('heading').textContent = selected;
    $('modal').close();
    notice('Profile saved.', true);
  } catch (error) {
    dialogError(error);
  } finally {
    $('saveButton').disabled = false;
  }
};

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
let settingAuto = false;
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
function renderLanes(s, online, speed) {
  const stats = s.stats;
  const lanes = new Map();
  $('options').hidden = $('save').hidden = online;
  $('heading').textContent = selected || (online ? 'Sessions' : 'Connection setup');
  $('pingSessions').hidden = $('lanes').hidden = $('sessionStatus').hidden = !online;
  $('pingSessions').disabled = !stats.online;
  $('autoPing').disabled = settingAuto || (!online && state !== 'idle');
  if (online) {
    if (!settingAuto) $('autoPing').checked = stats.autoPing;
    const status = `${routeName(s.mode)} · ${stats.online}/${s.sessions} online · ${stats.reconnecting} reconnecting`;
    if ($('sessionStatus').textContent !== status) $('sessionStatus').textContent = status;
    for (const lane of stats.lanes || []) {
      const row = laneRows.get(lane.id) || laneRow(lane.id);
      const before = last?.lanes.get(lane.id);
      lanes.set(lane.id, lane);
      row.dataset.state = lane.state;
      row.querySelector('.laneState').textContent = lane.state[0].toUpperCase() + lane.state.slice(1);
      row.querySelector('.laneResolver').textContent = lane.resolver || '';
      row.querySelector('.laneDown').textContent = formatRate(speed('down', lane, before)).join(' ');
      row.querySelector('.laneUp').textContent = formatRate(speed('up', lane, before)).join(' ');
      const result = row.querySelector('.latency');
      latency(result, lane.pingMs);
      const ping = row.querySelector('button');
      ping.disabled = lane.state !== 'online';
      ping.setAttribute('aria-label', `Ping session ${lane.id}, ${result.textContent}`);
    }
  }
  for (const [id, row] of laneRows) {
    if (!lanes.has(id)) {
      row.remove();
      laneRows.delete(id);
    }
  }
  return lanes;
}
function render(s) {
  info = s;
  state = s.state;
  document.body.dataset.state = state;
  const idle = state === 'idle',
    online = state === 'online';
  $('state').textContent = {
    idle: 'Disconnected',
    starting: 'Connecting…',
    online: s.stats.online ? (s.vpn ? 'VPN running' : 'Proxy ready') : (s.stats.reconnecting ? 'Reconnecting…' : 'Connecting…'),
    stopping: 'Disconnecting…',
  }[state];
  $('action').textContent = {
    idle: 'Connect',
    starting: 'Cancel',
    online: 'Disconnect',
    stopping: 'Stopping…',
  }[state];
  $('options').disabled = $('profiles').disabled = !idle;
  $('save').disabled = !idle;
  $('power').disabled = busy || state === 'stopping';
  $('version').textContent = 'v' + s.version;
  $('timer').textContent = [
    Math.floor(s.seconds / 3600),
    Math.floor(s.seconds / 60) % 60,
    s.seconds % 60,
  ]
    .map((n) => String(n).padStart(2, '0'))
    .join(':');
  const learned = (s.stats.lanes || []).map((lane) => lane.hostKey).find(Boolean) || '';
  const unpinned = !$('fingerprint').value.trim();
  $('hostKeyNote').hidden = !(online && learned && unpinned);
  if (learned) {
    $('pinHostKey').dataset.key = learned;
    $('hostKeyText').textContent = `This server presented ${learned}. Pin it so a different key is refused next time.`;
  }
  const active = saved.find((p) => p.id && p.id === s.active);
  $('route').textContent = active
    ? `${active.name} · ${describe(active).text}`
    : routeName(s.mode || $('transport').value);
  const now = performance.now();
  const speed = (key, current, previous) => online && previous
    ? Math.max(0, (1000 * (current[key] - previous[key])) / Math.max(1, now - last.time)) : 0;
  for (const key of ['down', 'up']) rate(key, speed(key, s.stats, last));
  const lanes = renderLanes(s, online, speed);
  last = online ? { time: now, ...s.stats, lanes } : null;
  $('activity').textContent = online
    ? `${s.stats.active} active flow${s.stats.active === 1 ? '' : 's'}`
    : android ? 'Android' : s.admin ? 'Administrator' : 'Standard user';
  if (s.error && knownError !== s.error) notice(s.error);
  knownError = s.error;
  updateRouting();
}
async function refresh() {
  const seq = ++generation;
  clearTimeout(timer);
  try {
    const s = await api('status');
    if (seq !== generation) return;
    if (state === 'lost') notice('');
    render(s);
  } catch (e) {
    if (seq !== generation) return;
    state = 'lost';
    document.body.dataset.state = state;
    last = null;
    rate('up', 0);
    rate('down', 0);
    $('activity').textContent = 'Connection status unknown';
    $('sessionStatus').hidden = $('lanes').hidden = $('pingSessions').hidden = true;
    $('autoPing').disabled = true;
    $('state').textContent = 'App unavailable';
    $('power').disabled = $('options').disabled = $('save').disabled = $('profiles').disabled = true;
    $('action').textContent = 'Offline';
    notice(
      e instanceof TypeError
        ? 'Cannot reach the local app. Reopen Ragnar-Rocket if it has stopped.'
        : e.message,
    );
  } finally {
    if (token && seq === generation)
      timer = setTimeout(refresh, ['starting', 'stopping'].includes(state) ? 300 : 1000);
  }
}
form.onsubmit = async (e) => {
  e.preventDefault();
  if (busy || !['idle', 'starting', 'online'].includes(state)) return;
  const connecting = state === 'idle';
  const p = connecting ? collect(true) : {};
  if (!p) return;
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
if (android) {
  document.querySelector('input[value="vpn"]').defaultChecked = true;
  $('vpnLabel').textContent = 'Android VPN';
  $('saveHint').textContent = 'Encrypted on this device with Android Keystore. Includes any link and password you entered.';
  $('guideTitle').textContent = 'Connect your device';
  $('routeGuide').textContent = 'Select Android VPN and allow the system request to route traffic from other apps. Local proxy works with apps configured for SOCKS5. You can leave the dashboard and disconnect from the notification.';
  const current = JSON.parse(android.call('current', '{}')).value;
  if (current) load(current);
  else modes();
} else modes();
adjust($('sessions').value);
$('save').disabled = $('profiles').disabled = true;
refresh();
if (token)
  api('profiles')
    .then(profiles)
    .catch((e) => notice(e.message));
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && !busy && token) refresh();
});
