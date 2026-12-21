// 拉取远程订阅源 + 合并固化节点，去重后生成 base64 订阅与 Clash 订阅
// 用法: node scripts/build.mjs
// 产物: dist/nodes.txt(明文节点)  dist/sub.txt(base64 节点串)  dist/clash.yaml(Clash/mihomo 配置)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(__dirname, '..');
const sourcesFile = path.join(root, 'sources.txt');
const nodesFile = path.join(root, 'nodes.txt');
const distDir = path.join(root, 'dist');

function readLines(p) {
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, 'utf8')
    .split(/\r?\n/)
    .map(s => s.trim())
    .filter(s => s && !s.startsWith('#'));
}

function safeB64Decode(str) {
  try {
    const clean = str.replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/=_-]+$/.test(clean)) return null;
    const buf = Buffer.from(clean, 'base64');
    const text = buf.toString('utf8');
    return /[\x20-\x7e]|[\u4e00-\u9fff]/.test(text) && text.includes('://') ? text : null;
  } catch { return null; }
}

// 从 clash yaml 文本里把 proxy 条目尽量还原成分享串
function clashToNodes(text) {
  const out = [];
  const m = text.match(/proxies:\s*\n([\s\S]*?)(\n[a-zA-Z][\w-]*:|$)/);
  if (!m) return out;
  const block = m[1];
  const items = block.split(/\n\s*-\s+/).slice(1);
  for (const it of items) {
    const kv = {};
    const re = /(\w+)\s*:\s*"?([,"{}]*)"?/g;
    let mm;
    while ((mm = re.exec(it)) !== null) kv[mm[1]] = mm[2].trim();
    const { type, server, port, password, uuid, cipher, name } = kv;
    if (!server || !port) continue;
    const tag = name ? `#${encodeURIComponent(name)}` : '';
    try {
      if (type === 'ss' && password && cipher) {
        out.push(`ss://${Buffer.from(`${cipher}:${password}@${server}:${port}`).toString('base64')}${tag}`);
      } else if (type === 'trojan' && password) {
        const sni = kv.sni || kv['peer'] || '';
        out.push(`trojan://${password}@${server}:${port}${sni ? `?sni=${sni}` : ''}${tag}`);
      } else if (type === 'vless' && uuid) {
        const q = new URLSearchParams();
        if (kv.network) q.set('type', kv.network);
        if (kv.tls === 'true' || kv.security) q.set('security', kv.security || 'tls');
        if (kv.sni) q.set('sni', kv.sni);
        if (kv.flow) q.set('flow', kv.flow);
        const qs = q.toString();
        out.push(`vless://${uuid}@${server}:${port}${qs ? `?${qs}` : ''}${tag}`);
      }
    } catch { /* skip */ }
  }
  return out;
}

const RESERVED = [
  /^10\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^127\./,
  /^192\.0\.2\./, /^198\.51\.100\./, /^203\.0\.113\./, /^169\.254\./, /^0\.0\.0\.0$/,
];

function ipReserved(ip) { return RESERVED.some(r => r.test(ip)); }

function parseServer(node) {
  const m = node.match(/:\/\/(?:[^@\s]+@)?([^:/?#]+):(\d+)/);
  if (!m) return null;
  return { server: m[1], port: parseInt(m[2], 10) };
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function portOk(port) { const n = Number(port); return Number.isInteger(n) && n >= 1 && n <= 65535; }

// vless 严格校验：vision 流必须配合 TLS / REALITY，否则内核无法加载
function validVless(node) {
  const m = node.match(/^vless:\/\/([^@]+)@([^:/?#]+):(\d+)(?:\/?\?([^#]*))?/);
  if (!m) return false;
  const [, uuid, server, port, qs] = m;
  if (!UUID_RE.test(uuid)) return false;
  if (!server || !portOk(port)) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(server) && ipReserved(server)) return false;
  const q = new URLSearchParams(qs || '');
  const flow = (q.get('flow') || '').toLowerCase();
  const security = (q.get('security') || '').toLowerCase();
  if (flow === 'xtls-rprx-vision' && !['tls', 'reality'].includes(security)) return false;
  return true;
}

function validTrojan(node) {
  const m = node.match(/^trojan:\/\/([^@]+)@([^:/?#]+):(\d+)/);
  if (!m) return false;
  const [, password, server, port] = m;
  if (!password || !server || !portOk(port)) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(server) && ipReserved(server)) return false;
  return true;
}

function validSs(node) {
  const m = node.match(/^ss:\/\/(.+)$/);
  if (!m) return false;
  let rest = m[1].split('#')[0];
  let hostPort = '';
  if (rest.includes('@')) {
    hostPort = rest.split('@')[1];
  } else {
    try {
      const dec = Buffer.from(rest.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
      hostPort = dec.includes('@') ? dec.split('@')[1] : '';
    } catch { return false; }
  }
  const hm = hostPort.match(/^([^:]+):(\d+)/);
  if (!hm || !portOk(hm[2])) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hm[1]) && ipReserved(hm[1])) return false;
  return true;
}

function validVmess(node) {
  try {
    const b64 = node.slice(8).replace(/-/g, '+').replace(/_/g, '/');
    const j = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
    if (!j.add || !j.port || !j.id) return false;
    if (!portOk(j.port)) return false;
    if (/^\d+\.\d+\.\d+\.\d+$/.test(j.add) && ipReserved(j.add)) return false;
    return true;
  } catch { return false; }
}

function validNode(node) {
  if (node.startsWith('vmess://')) return validVmess(node);
  if (node.startsWith('vless://')) return validVless(node);
  if (node.startsWith('trojan://')) return validTrojan(node);
  if (node.startsWith('ss://') || node.startsWith('ssr://')) return validSs(node);
  const p = parseServer(node);
  if (!p || !portOk(p.port)) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(p.server) && ipReserved(p.server)) return false;
  return true;
}

const SCHEME_RE = /(?:vless|vmess|trojan|ssr?|hysteria2?|tuic):\/\//gi;

// 按 scheme 起点切片：相邻节点即使没有空白分隔，也能正确拆开
function splitByScheme(text) {
  const starts = [];
  let m;
  SCHEME_RE.lastIndex = 0;
  while ((m = SCHEME_RE.exec(text))) starts.push(m.index);
  const out = [];
  for (let i = 0; i < starts.length; i++) {
    const end = i + 1 < starts.length ? starts[i + 1] : text.length;
    const node = text.slice(starts[i], end).split(/\r?\n/)[0].trim();
    if (node) out.push(node);
  }
  return out;
}

function extractFromText(text) {
  const nodes = new Set();
  for (const n of splitByScheme(text)) nodes.add(n);
  let dec = safeB64Decode(text);
  if (dec) {
    for (const n of splitByScheme(dec)) nodes.add(n);
    const dec2 = safeB64Decode(dec);
    if (dec2) for (const n of splitByScheme(dec2)) nodes.add(n);
  }
  if (/proxies:/.test(text)) for (const n of clashToNodes(text)) nodes.add(n);
  return [...nodes];
}

async function fetchSource(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);
  try {
    const r = await fetch(url, { signal: ctrl.signal, redirect: 'follow', headers: { 'User-Agent': 'Mozilla/5.0' } });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const buf = Buffer.from(await r.arrayBuffer());
    return buf.toString('utf8');
  } catch (e) {
    console.warn(`[skip] ${url} -> ${e.message}`);
    return '';
  } finally { clearTimeout(timer); }
}

/* ============ 节点串 -> mihomo(Clash Meta) proxies ============ */

function b64decode(s) {
  return Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}
function yamlStr(v) {
  return '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}
function hostPort(rest) {
  let m = rest.match(/^\[([^\]]+)\]:(\d+)/);
  if (m) return { server: m[1], port: Number(m[2]) };
  m = rest.match(/^([^:/?#]+):(\d+)/);
  if (m) return { server: m[1], port: Number(m[2]) };
  return null;
}

function parseVless(node) {
  let m = node.match(/^vless:\/\/([^@]+)@\[([^\]]+)\]:(\d+)(?:\?([^#]*))?(?:#(.*))?$/)
    || node.match(/^vless:\/\/([^@]+)@([^:/?#]+):(\d+)(?:\?([^#]*))?(?:#(.*))?$/);
  if (!m) return null;
  const [, uuid, server, port, qs, nameRaw] = m;
  if (!uuid || !server || !port) return null;
  const q = new URLSearchParams(qs || '');
  const name = nameRaw ? decodeURIComponent(nameRaw) : `${server}:${port}`;
  const network = (q.get('type') || 'tcp').toLowerCase();
  const security = (q.get('security') || '').toLowerCase();
  const o = { name, type: 'vless', server, port: Number(port), uuid, udp: true, network };
  const encryption = q.get('encryption');
  if (encryption && encryption !== 'none') o.encryption = encryption;
  const flow = q.get('flow');
  if (flow) o.flow = flow;
  const sni = q.get('sni') || q.get('servername');
  const fp = q.get('fp');
  if (security === 'reality') {
    o.tls = true;
    o['reality-opts'] = { 'public-key': q.get('pbk') || '', 'short-id': q.get('sid') || '' };
    if (sni) o.servername = sni;
  } else if (security === 'tls') {
    o.tls = true;
    if (sni) o.servername = sni;
  }
  if (fp) o['client-fingerprint'] = fp;
  const alpn = q.get('alpn');
  if (alpn) o.alpn = alpn.split(',').filter(Boolean);
  if (network === 'ws') {
    const host = q.get('host');
    const p = q.get('path') || '/';
    o['ws-opts'] = { path: decodeURIComponent(p), headers: host ? { Host: host } : {} };
  } else if (network === 'grpc') {
    o['grpc-opts'] = { 'grpc-service-name': (q.get('serviceName') || q.get('servicename') || '').split(',')[0] };
  }
  return o;
}

function parseVmess(node) {
  let j;
  try { j = JSON.parse(b64decode(node.slice(8))); } catch { return null; }
  if (!j.add || !j.port || !j.id) return null;
  const name = j.ps || `${j.add}:${j.port}`;
  const network = (j.net || 'tcp').toLowerCase();
  const o = {
    name, type: 'vmess', server: j.add, port: Number(j.port), uuid: j.id,
    alterId: Number(j.aid || 0), cipher: j.scy || 'auto', network, udp: true,
  };
  if (j.tls === 'tls' || j.tls === true) {
    o.tls = true;
    o.servername = j.sni || j.host || '';
  }
  const alpn = j.alpn;
  if (alpn) o.alpn = String(alpn).split(',').filter(Boolean);
  if (network === 'ws') {
    o['ws-opts'] = { path: j.path || '/', headers: j.host ? { Host: j.host } : {} };
  } else if (network === 'grpc') {
    o['grpc-opts'] = { 'grpc-service-name': (j.path || '').split(',')[0] };
  }
  return o;
}

function parseTrojan(node) {
  let m = node.match(/^trojan:\/\/([^@]+)@\[([^\]]+)\]:(\d+)(?:\?([^#]*))?(?:#(.*))?$/)
    || node.match(/^trojan:\/\/([^@]+)@([^:/?#]+):(\d+)(?:\?([^#]*))?(?:#(.*))?$/);
  if (!m) return null;
  const [, password, server, port, qs, nameRaw] = m;
  if (!password || !server || !port) return null;
  const q = new URLSearchParams(qs || '');
  const name = nameRaw ? decodeURIComponent(nameRaw) : `${server}:${port}`;
  const network = (q.get('type') || 'tcp').toLowerCase();
  const o = { name, type: 'trojan', server, port: Number(port), password, network, udp: true };
  const sni = q.get('sni') || q.get('peer');
  if (sni) o.sni = sni;
  const alpn = q.get('alpn');
  if (alpn) o.alpn = alpn.split(',').filter(Boolean);
  if (network === 'ws') {
    const host = q.get('host');
    o['ws-opts'] = { path: q.get('path') || '/', headers: host ? { Host: host } : {} };
  }
  return o;
}

const SS_METHOD_MAP = {
  'chacha20-poly1305': 'chacha20-ietf-poly1305',
  'chacha20': 'chacha20-ietf',
};
const SS_METHOD_OK = new Set([
  'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm',
  'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb',
  'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
  'chacha20', 'chacha20-ietf', 'chacha20-ietf-poly1305',
  'xchacha20-ietf-poly1305', 'xchacha20-poly1305', 'rc4-md5', 'none',
  '2022-blake3-aes-128-gcm', '2022-blake3-aes-192-gcm',
  '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305',
]);

function parseSs(node) {
  let rest = node.slice(5).split('#')[0];
  if (/[?&]plugin=/.test(rest)) return null; // 带 plugin(v2ray-plugin 等)的 ss 暂不支持
  let method, password, server, port;
  let cred, hp;
  if (rest.includes('@')) {
    [cred, hp] = rest.split('@');
    let credDec = cred;
    try { const d = b64decode(cred); if (d.includes(':')) credDec = d; } catch {}
    [method, password] = credDec.split(':');
  } else {
    const dec = b64decode(rest);
    [cred, hp] = dec.split('@');
    [method, password] = cred.split(':');
  }
  const hp2 = hostPort(hp);
  if (!hp2) return null;
  server = hp2.server; port = hp2.port;
  if (!server || !port || !method || !password) return null;
  method = SS_METHOD_MAP[method] || method;
  if (!SS_METHOD_OK.has(method)) return null;
  const nameRaw = node.split('#')[1];
  const name = nameRaw ? decodeURIComponent(nameRaw) : `${server}:${port}`;
  return { name, type: 'ss', server, port: Number(port), cipher: method, password, udp: true };
}

function dumpProxy(o) {
  const lines = [`  - name: ${yamlStr(o.name)}`, `    type: ${o.type}`, `    server: ${yamlStr(o.server)}`, `    port: ${o.port}`, `    udp: ${o.udp}`];
  if (o.uuid) lines.push(`    uuid: ${yamlStr(o.uuid)}`);
  if (o.alterId !== undefined) lines.push(`    alterId: ${o.alterId}`);
  if (o.cipher) lines.push(`    cipher: ${yamlStr(o.cipher)}`);
  if (o.password) lines.push(`    password: ${yamlStr(o.password)}`);
  if (o.encryption) lines.push(`    encryption: ${yamlStr(o.encryption)}`);
  if (o.flow) lines.push(`    flow: ${yamlStr(o.flow)}`);
  if (o.network) lines.push(`    network: ${o.network}`);
  if (o.tls !== undefined) lines.push(`    tls: ${o.tls}`);
  if (o.servername) lines.push(`    servername: ${yamlStr(o.servername)}`);
  if (o.sni) lines.push(`    sni: ${yamlStr(o.sni)}`);
  if (o['client-fingerprint']) lines.push(`    client-fingerprint: ${yamlStr(o['client-fingerprint'])}`);
  if (o.alpn) lines.push(`    alpn: [${o.alpn.map(yamlStr).join(', ')}]`);
  if (o['reality-opts']) lines.push(`    reality-opts:\n      public-key: ${yamlStr(o['reality-opts']['public-key'])}\n      short-id: ${yamlStr(o['reality-opts']['short-id'])}`);
  if (o['ws-opts']) lines.push(`    ws-opts:\n      path: ${yamlStr(o['ws-opts'].path)}` + (o['ws-opts'].headers && o['ws-opts'].headers.Host ? `\n      headers:\n        Host: ${yamlStr(o['ws-opts'].headers.Host)}` : ''));
  if (o['grpc-opts']) lines.push(`    grpc-opts:\n      grpc-service-name: ${yamlStr(o['grpc-opts']['grpc-service-name'])}`);
  return lines.join('\n');
}

function buildClashYaml(list) {
  const proxies = [];
  const seen = new Set();
  for (const node of list) {
    let o = null;
    if (node.startsWith('vless://')) o = parseVless(node);
    else if (node.startsWith('vmess://')) o = parseVmess(node);
    else if (node.startsWith('trojan://')) o = parseTrojan(node);
    else if (node.startsWith('ss://')) o = parseSs(node);
    if (!o) continue;
    if (seen.has(o.name)) o.name = `${o.name}#${proxies.length + 1}`;
    seen.add(o.name);
    proxies.push(o);
  }
  const names = proxies.map(p => yamlStr(p.name));
  const head = [
    'mixed-port: 7890',
    'allow-lan: false',
    'mode: rule',
    'log-level: info',
    'ipv6: true',
    'external-controller: 127.0.0.1:9090',
    'dns:',
    '  enable: true',
    '  enhanced-mode: fake-ip',
    '  nameserver: [223.5.5.5, 119.29.29.29]',
    '  fallback: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]',
    'proxies:',
    proxies.map(dumpProxy).join('\n'),
    'proxy-groups:',
    '  - name: 🔰 节点选择',
    '    type: select',
    '    proxies: [♻️ 自动选择' + (names.length ? ', ' + names.join(', ') : '') + ']',
    '  - name: ♻️ 自动选择',
    '    type: url-test',
    '    url: https://www.gstatic.com/generate_204',
    '    interval: 300',
    '    tolerance: 50',
    '    proxies: [' + names.join(', ') + ']',
    'rules:',
    '  - GEOIP,CN,DIRECT',
    '  - MATCH,🔰 节点选择',
  ].join('\n');
  return { yaml: head + '\n', count: proxies.length };
}

async function main() {
  const sources = readLines(sourcesFile);
  const fixed = readLines(nodesFile);
  const all = new Set(fixed);

  console.log(`固化节点: ${fixed.length}`);
  console.log(`远程源: ${sources.length}`);

  for (const url of sources) {
    const text = await fetchSource(url);
    if (!text) continue;
    const nodes = extractFromText(text);
    nodes.forEach(n => all.add(n));
    console.log(`[ok] ${url} -> +${nodes.length}`);
  }

  const list = [...all].filter(n => n && n.length > 12 && /^(vless|vmess|trojan|ss|ssr|hysteria2?|tuic):\/\//.test(n) && validNode(n));
  fs.mkdirSync(distDir, { recursive: true });
  fs.writeFileSync(path.join(distDir, 'nodes.txt'), list.join('\n') + '\n', 'utf8');
  const b64 = Buffer.from(list.join('\n'), 'utf8').toString('base64');
  fs.writeFileSync(path.join(distDir, 'sub.txt'), b64, 'utf8');

  // 生成 Clash / mihomo 订阅配置
  const { yaml: clashYaml, count: clashCount } = buildClashYaml(list);
  fs.writeFileSync(path.join(distDir, 'clash.yaml'), clashYaml, 'utf8');

  const byProto = {};
  for (const n of list) {
    const p = n.split('://')[0];
    byProto[p] = (byProto[p] || 0) + 1;
  }
  console.log(`\n汇总去重后节点: ${list.length}`);
  console.log(`Clash 订阅: dist/clash.yaml  proxies=${clashCount}`);
  console.log(JSON.stringify(byProto, null, 2));
}

main().catch(e => { console.error(e); process.exit(1); });
