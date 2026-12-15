// 拉取远程订阅源 + 合并固化节点，去重后生成 base64 订阅
// 用法: node scripts/build.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(__dirname, '..');
const sourcesFile = path.join(root, 'sources.txt');
const nodesFile = path.join(root, 'nodes.txt');
const distDir = path.join(root, 'dist');

const PROTO_RE = /(vless|trojan|ssr?|vmess|hysteria2?|tuic):\/\/[^\s#]+(?:#[^\s]*)?/gi;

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
    const re = /(\w+)\s*:\s*"?([^,"{}]*)"?/g;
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
  const m = node.match(/:\/\/(?:[^\s@]+@)?([^:\/?#]+):(\d+)/);
  if (!m) return null;
  return { server: m[1], port: parseInt(m[2], 10) };
}

function validNode(node) {
  if (node.startsWith('vmess://')) {
    try {
      const b64 = node.slice(8).replace(/-/g, '+').replace(/_/g, '/');
      const j = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
      if (!j.add || !j.port) return false;
      if (/^\d+\.\d+\.\d+\.\d+$/.test(j.add) && ipReserved(j.add)) return false;
      if (Number(j.port) < 1 || Number(j.port) > 65535) return false;
      return true;
    } catch { return false; }
  }
  const p = parseServer(node);
  if (!p || p.port < 1 || p.port > 65535) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(p.server) && ipReserved(p.server)) return false;
  return true;
}

function extractFromText(text) {
  const nodes = new Set();
  for (const m of text.matchAll(PROTO_RE)) nodes.add(m[0].trim());
  let dec = safeB64Decode(text);
  if (dec) {
    for (const m of dec.matchAll(PROTO_RE)) nodes.add(m[0].trim());
    const dec2 = safeB64Decode(dec);
    if (dec2) for (const m of dec2.matchAll(PROTO_RE)) nodes.add(m[0].trim());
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

  const list = [...all].filter(n => n && n.length > 12 && validNode(n));
  fs.mkdirSync(distDir, { recursive: true });
  fs.writeFileSync(path.join(distDir, 'nodes.txt'), list.join('\n') + '\n', 'utf8');
  const b64 = Buffer.from(list.join('\n'), 'utf8').toString('base64');
  fs.writeFileSync(path.join(distDir, 'sub.txt'), b64, 'utf8');

  const byProto = {};
  for (const n of list) {
    const p = n.split('://')[0];
    byProto[p] = (byProto[p] || 0) + 1;
  }
  console.log(`\n汇总去重后节点: ${list.length}`);
  console.log(JSON.stringify(byProto, null, 2));
}

main().catch(e => { console.error(e); process.exit(1); });
