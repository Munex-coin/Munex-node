// Munex registry Worker v8 (2026-12-20). Not consensus, never touches keys/coins.
// Discovers nodes three ways: static seed IP, probe-proven POST /register
// (IP or Cloudflare Tunnel), and crawling GET /peers on known nodes.
// GET / = HTML list, GET /nodes = JSON, GET /health, POST /register.
// Signed heartbeat: optional Ed25519 (WebCrypto has no secp256k1). Canonical
// string: "munex-registry-v8\n<type>\n<ip|host>\n<node_id>\n<timestamp>\n
// <height>\n<miners>\n<peers>\n<version>" (empty for absent). pubkey is raw
// 32-byte Ed25519, base64 or hex; signature likewise. First signed register
// pins the pubkey; a later signed register with a different key is rejected.
// Unsigned register is allowed but only listed after a live Munex probe.

const SEED_IP = "62.83.173.198";
const WS_PORT = 8080, P2P_PORT = 8081, API_PORT = 8085;
const KV_KEY = "pool:v2", KV_KEY_V7 = "pool:v1";
const MAX_NODES = 500, MAX_CRAWL_SOURCES = 50, CONCURRENCY = 10;
const FAILS_TO_DROP = 3;
const HEARTBEAT_EXPIRY_MS = 15 * 60_000;
const STATS_STALE_MS = 10 * 60_000;
const PROBE_TIMEOUT_MS = 4000;
const REFRESH_MIN_MS = 60_000, REGISTER_MIN_MS = 60_000, REGISTER_FAIL_MS = 10_000;
const STATIC_TUNNELS = [];
const SITE = "https://munex-coin.pages.dev";

const state = { pool: null, lastRefresh: 0, refreshing: false, lastRegister: new Map(), lastRegisterFail: new Map() };
const now = () => Date.now();
const seedIpOf = (env) => (isPublicIP(env?.SEED_IP) ? env.SEED_IP : SEED_IP);
const bracket = (ip) => (ip.includes(":") ? `[${ip}]` : ip);

function isIPv4(s) {
  const p = String(s).split(".");
  return p.length === 4 && p.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255);
}

function isPublicIP(s) {
  if (typeof s !== "string" || !s) return false;
  if (isIPv4(s)) {
    const [a, b, c] = s.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && (b === 168 || (b === 0 && c <= 2) || (b === 88 && c === 99))) return false;
    if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    return true;
  }
  if (!/^[0-9a-fA-F:]+$/.test(s) || !s.includes(":")) return false;
  const low = s.toLowerCase();
  if (low === "::" || low === "::1" || low.startsWith("::ffff:")) return false;
  if (/^fe[89ab]/.test(low) || /^f[cd]/.test(low) || low.startsWith("ff")) return false;
  if (low.startsWith("2001:db8") || low.startsWith("100:")) return false;
  return true;
}

function isValidHostname(s) {
  if (typeof s !== "string") return false;
  const h = s.trim().toLowerCase();
  if (!h || h.length > 253 || !h.includes(".") || h.includes(":") || isIPv4(h)) return false;
  if (h === "localhost" || /\.(localhost|local|internal|lan|home|corp|invalid|test|example)$/.test(h)) return false;
  if (h === "metadata.google.internal") return false;
  const labels = h.split(".");
  if (/^\d+$/.test(labels[labels.length - 1])) return false;
  return labels.every((l) => l.length >= 1 && l.length <= 63 && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l));
}

function validPort(p, fallback) {
  if (p === undefined || p === null) return fallback;
  const n = Number(p);
  return Number.isInteger(n) && n >= 1024 && n <= 65535 && n !== API_PORT ? n : null;
}

function hostPortFrom(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  let v = value.trim();
  const scheme = v.indexOf("://");
  if (scheme !== -1) v = v.slice(scheme + 3);
  v = v.split(/[/?#]/)[0].split("@").pop();
  if (!v) return null;
  if (v.startsWith("[")) {
    const end = v.indexOf("]");
    if (end === -1) return null;
    const m = v.slice(end + 1).match(/^:(\d+)$/);
    return { host: v.slice(1, end), port: m ? Number(m[1]) : null };
  }
  const parts = v.split(":");
  if (parts.length === 2) return { host: parts[0], port: /^\d+$/.test(parts[1]) ? Number(parts[1]) : null };
  return { host: v, port: null };
}

function newEntry(type, addr, source, extra = {}) {
  const tunnel = type === "tunnel";
  const wsPort = tunnel ? 443 : (extra.ws_port || WS_PORT);
  const p2pPort = tunnel ? 0 : (extra.p2p_port || P2P_PORT);
  return {
    key: tunnel ? "host:" + addr : addr, type, ip: tunnel ? "" : addr, host: tunnel ? addr : "",
    tunnel, seed: source === "seed", source, ws_port: wsPort, p2p_port: p2pPort,
    ws_url: tunnel ? `wss://${addr}/ws` : `ws://${bracket(addr)}:${wsPort}/ws`,
    p2p: tunnel ? "" : `${bracket(addr)}:${p2pPort}`,
    p2p_ws: tunnel ? `wss://${addr}/p2p` : "",
    node_id: extra.node_id || "", version: extra.version || "", pubkey: "",
    height: null, miners: null, peers: null, stats_at: null, stats_source: "",
    first_seen: now(), last_seen: now(), last_ok: 0, last_heartbeat: 0, fails: 0, probed: false,
  };
}

async function loadPool(env) {
  if (env?.REGISTRY_KV) {
    try {
      const raw = (await env.REGISTRY_KV.get(KV_KEY)) || (await env.REGISTRY_KV.get(KV_KEY_V7));
      if (raw) {
        const arr = JSON.parse(raw);
        if (Array.isArray(arr)) {
          const map = new Map();
          for (const e of arr) {
            if (!e) continue;
            if (e.host && isValidHostname(e.host)) {
              const base = newEntry("tunnel", e.host.toLowerCase(), e.source || "register");
              map.set(base.key, { ...base, ...e, key: base.key, type: "tunnel", tunnel: true });
            } else if (e.ip && isPublicIP(e.ip)) {
              const base = newEntry("ip", e.ip, e.source || "register", e);
              map.set(base.key, { ...base, ...e, key: base.key, type: "ip", tunnel: false });
            }
          }
          state.pool = map;
          return map;
        }
      }
    } catch { /* fall through to memory */ }
  }
  if (!state.pool) state.pool = new Map();
  return state.pool;
}

async function savePool(env) {
  if (!state.pool || !env?.REGISTRY_KV) return;
  try { await env.REGISTRY_KV.put(KV_KEY, JSON.stringify([...state.pool.values()])); } catch { /* memory still serves */ }
}

function upsert(pool, type, addr, source, extra = {}) {
  const key = type === "tunnel" ? "host:" + addr : addr;
  let e = pool.get(key);
  if (!e) { e = newEntry(type, addr, source, extra); pool.set(key, e); return e; }
  e.last_seen = now();
  if (source === "seed") { e.seed = true; e.source = "seed"; }
  if (type === "ip" && (extra.ws_port || extra.p2p_port)) {
    if (extra.ws_port) e.ws_port = extra.ws_port;
    if (extra.p2p_port) e.p2p_port = extra.p2p_port;
    e.ws_url = `ws://${bracket(addr)}:${e.ws_port}/ws`;
    e.p2p = `${bracket(addr)}:${e.p2p_port}`;
  }
  if (extra.node_id) e.node_id = extra.node_id;
  if (extra.version) e.version = extra.version;
  return e;
}

const intOrNull = (v) => (Number.isInteger(v) && v >= 0 ? v : null);
function pickInt(obj, keys) {
  for (const k of keys) { const v = intOrNull(obj?.[k]); if (v !== null) return v; }
  return null;
}
function parseStats(body) {
  if (!body || typeof body !== "object") return null;
  const o = body.stats && typeof body.stats === "object" ? { ...body, ...body.stats } : body;
  const peers = Array.isArray(o.peers) ? o.peers.length
    : pickInt(o, ["peers", "peer_count", "peers_connected", "connected_peers"]);
  const out = {
    height: pickInt(o, ["height", "chain_height", "block_height", "tip_height"]),
    miners: pickInt(o, ["miners", "miners_active", "active_miners", "miner_count"]),
    peers,
    version: typeof o.version === "string" ? o.version.slice(0, 64) : "",
    node_id: typeof (o.node_id || o.id) === "string" ? String(o.node_id || o.id).slice(0, 128) : "",
    posw: typeof o.version === "string" && o.version.includes("PoSW"),
  };
  return out.height === null && out.miners === null && out.peers === null && !out.version ? null : out;
}
function applyStats(e, stats, source, t = now()) {
  if (!stats) return;
  let any = false;
  for (const k of ["height", "miners", "peers"]) if (stats[k] !== null && stats[k] !== undefined) { e[k] = stats[k]; any = true; }
  if (stats.version) e.version = stats.version;
  if (stats.node_id) e.node_id = stats.node_id;
  if (any) { e.stats_at = t; e.stats_source = source; }
}

async function fetchJson(url, timeoutMs = PROBE_TIMEOUT_MS) {
  const res = await fetch(url, {
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
    headers: { "User-Agent": "munex-registry/8.0", Accept: "application/json" },
  });
  const text = (await res.text()).slice(0, 262144);
  let body = null;
  try { body = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, ok: res.ok, body };
}

const ipHost = (ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip.replaceAll(".", "-") + ".sslip.io" : bracket(ip);
async function probeIp(ip, wsPort = WS_PORT) {
  let alive = false;
  try {
    const r = await fetchJson(`http://${ipHost(ip)}:${wsPort}/healthz`);
    alive = r.ok && r.body?.service === "mcx-miner-ws";
  } catch { /* try API fallback */ }
  let stats = null;
  const api = await Promise.all(["/health", "/stats"].map(async (path) => {
    try { return parseStats((await fetchJson(`http://${ipHost(ip)}:${API_PORT}${path}`, 2500)).body); }
    catch { return null; }
  }));
  for (const s of api) {
    if (s) stats = { ...(stats || {}), ...Object.fromEntries(Object.entries(s).filter(([, v]) => v !== null && v !== "" && v !== false)), posw: !!(stats?.posw || s.posw) };
  }
  if (!alive && !(stats?.posw && stats.height !== null)) return { ok: false };
  return { ok: true, stats };
}

async function probeTunnel(host) {
  try {
    const r = await fetchJson(`https://${host}/healthz`);
    if (!r.ok || r.body?.service !== "mcx-miner-ws") return { ok: false };
  } catch { return { ok: false }; }
  let stats = null;
  try {
    const r = await fetchJson(`https://${host}/health`);
    const s = parseStats(r.body);
    if (s && (s.posw || s.height !== null)) stats = s;
  } catch { /* tunnel exposes WS only; stats come from heartbeat */ }
  return { ok: true, stats };
}
const probeEntry = (e) => (e.tunnel ? probeTunnel(e.host) : probeIp(e.ip, e.ws_port));

async function probeRetry(fn) {
  let r = { ok: false };
  for (let i = 0; i < 3; i++) {
    r = await fn();
    if (r.ok) return r;
    if (i < 2) await new Promise((res) => setTimeout(res, 1200));
  }
  return r;
}

function candidatesFromPeers(data) {
  const list = Array.isArray(data?.peers) ? data.peers : Array.isArray(data) ? data : [];
  const out = [], seen = new Set();
  for (const p of list.slice(0, 200)) {
    const before = out.length;
    const fields = typeof p === "string" ? [p]
      : p && typeof p === "object" ? [p.p2p_ws, p.ws_url, p.url, p.p2p, p.host, p.ip] : [];
    for (const f of fields) {
      const hp = hostPortFrom(f);
      if (!hp?.host) continue;
      const host = hp.host.toLowerCase();
      let cand = null;
      if (isPublicIP(host)) {
        const isWs = typeof f === "string" && /^(wss?|https?):\/\//.test(f) && f.includes("/ws");
        cand = { type: "ip", addr: host, ws_port: isWs ? validPort(hp.port, WS_PORT) : WS_PORT, p2p_port: isWs ? P2P_PORT : validPort(hp.port, P2P_PORT) };
        if (!cand.ws_port || !cand.p2p_port) cand = null;
      } else if (isValidHostname(host)) {
        cand = { type: "tunnel", addr: host };
      }
      if (cand && !seen.has(cand.type + ":" + cand.addr)) { seen.add(cand.type + ":" + cand.addr); out.push(cand); }
      if (cand) break;
    }
    if (p && typeof p === "object" && out.length > before && typeof (p.node_id || p.id) === "string") {
      out[out.length - 1].node_id = String(p.node_id || p.id).slice(0, 128);
    }
  }
  return out;
}

async function crawlSource(e) {
  const url = e.tunnel ? `https://${e.host}/peers` : `http://${ipHost(e.ip)}:${API_PORT}/peers`;
  try {
    const r = await fetchJson(url);
    return r.ok ? candidatesFromPeers(r.body) : [];
  } catch { return []; }
}

async function mapLimit(items, fn) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, queue.length) }, async () => {
    while (queue.length) await fn(queue.shift());
  }));
}

const heartbeatExpired = (e, t = now()) =>
  e.source === "register" && !e.seed && e.last_heartbeat > 0 && t - e.last_heartbeat > HEARTBEAT_EXPIRY_MS;

async function refresh(env) {
  if (state.refreshing) return;
  state.refreshing = true;
  try {
    const pool = await loadPool(env);
    const t = now();
    const seedIp = seedIpOf(env);
    upsert(pool, "ip", seedIp, "seed");
    const staticHosts = new Set(STATIC_TUNNELS.filter(isValidHostname).map((h) => h.toLowerCase()));
    for (const h of staticHosts) upsert(pool, "tunnel", h, "tunnel-static");

    const crawlQueue = [], crawled = new Set();
    await mapLimit([...pool.values()], async (e) => {
      const probe = await probeEntry(e);
      if (probe.ok) {
        e.last_ok = t; e.last_seen = t; e.fails = 0; e.probed = true;
        applyStats(e, probe.stats, e.tunnel ? "tunnel-health" : "api");
        crawlQueue.push(e);
      } else if (e.seed || (e.source === "tunnel-static" && staticHosts.has(e.host))) {
        e.fails = 0; e.last_seen = t; e.probed = false;
      } else e.fails += 1;
    });

    while (crawlQueue.length && crawled.size < MAX_CRAWL_SOURCES && pool.size < MAX_NODES) {
      const src = crawlQueue.shift();
      if (crawled.has(src.key)) continue;
      crawled.add(src.key);
      for (const cand of await crawlSource(src)) {
        const key = cand.type === "tunnel" ? "host:" + cand.addr : cand.addr;
        if (pool.has(key) || pool.size >= MAX_NODES) continue;
        const probe = cand.type === "tunnel" ? await probeTunnel(cand.addr) : await probeIp(cand.addr, cand.ws_port);
        if (!probe.ok) continue;
        const e = upsert(pool, cand.type, cand.addr, "crawl", cand);
        e.last_ok = t; e.last_seen = t; e.fails = 0; e.probed = true;
        applyStats(e, probe.stats, cand.type === "tunnel" ? "tunnel-health" : "api", t);
        crawlQueue.push(e);
      }
    }

    for (const [k, e] of pool) {
      if (!e.seed && (e.fails >= FAILS_TO_DROP || heartbeatExpired(e, t))) pool.delete(k);
    }
    if (pool.size > MAX_NODES) {
      const sorted = [...pool.values()].sort((a, b) => (b.seed - a.seed) || (b.last_ok - a.last_ok));
      for (const e of sorted.slice(MAX_NODES)) pool.delete(e.key);
    }
    state.lastRefresh = t;
    await savePool(env);
  } finally { state.refreshing = false; }
}

function servedList(pool) {
  const t = now();
  return [...pool.values()]
    .filter((e) => (e.seed || e.source === "tunnel-static" || e.last_ok > 0) && e.fails < 2 && !heartbeatExpired(e, t))
    .sort((a, b) => (b.seed - a.seed) || (b.last_ok - a.last_ok))
    .map((e) => {
      const stale = e.stats_at ? t - e.stats_at > STATS_STALE_MS : e.height !== null;
      return {
        id: e.node_id || e.key, type: e.type || (e.tunnel ? "tunnel" : "ip"),
        ip: e.ip || "", host: e.host || "", tunnel: e.tunnel === true,
        ws_url: e.ws_url, p2p: e.p2p || "", p2p_ws: e.tunnel && e.host ? `wss://${e.host}/p2p` : e.p2p_ws || "",
        ws_port: e.ws_port, p2p_port: e.p2p_port,
        height: e.height ?? null, miners: e.miners ?? null, peers: e.peers ?? null,
        version: e.version || "", node_id: e.node_id || "",
        online: e.probed === true && e.fails === 0, probed: e.probed === true,
        last_ok: e.last_ok || 0, last_heartbeat: e.last_heartbeat || 0,
        stats_at: e.stats_at || null, stats_source: e.stats_source || "",
        height_at: e.stats_at || null, height_stale: stale,
        source: e.source, seed: e.seed === true,
      };
    });
}

const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Allow-Headers": "Content-Type" };
function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { ...CORS, "Content-Type": "application/json", "Cache-Control": "no-store" } });
}

function decodeBytes(s) {
  if (typeof s !== "string" || !s || s.length > 512) return null;
  try {
    if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) return Uint8Array.from(s.match(/../g).map((h) => parseInt(h, 16)));
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch { return null; }
}

async function verifySignature(body, type, addr) {
  const pub = body.pubkey || body.public_key, sig = body.signature || body.sig;
  if (!pub && !sig) return { signed: false };
  if (!pub || !sig) return { error: "pubkey and signature must be sent together" };
  const ts = Number(body.timestamp);
  if (!Number.isFinite(ts) || Math.abs(now() - (ts < 1e12 ? ts * 1000 : ts)) > 5 * 60_000) {
    return { error: "signed heartbeat timestamp missing or outside 5 minutes" };
  }
  const pubBytes = decodeBytes(pub), sigBytes = decodeBytes(sig);
  if (!pubBytes || pubBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) return { error: "bad pubkey/signature encoding" };
  const f = (v) => (v === undefined || v === null ? "" : String(v));
  const msg = ["munex-registry-v8", type, addr, f(body.node_id), f(body.timestamp), f(body.height), f(body.miners), f(body.peers), f(body.version)].join("\n");
  try {
    const key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("Ed25519", key, sigBytes, new TextEncoder().encode(msg));
    return ok ? { signed: true, pubkey: pub } : { error: "signature verification failed" };
  } catch { return { error: "signature verification failed" }; }
}

async function handleRegister(request, env) {
  let body;
  try { body = await request.json(); } catch { return json({ ok: false, error: "body must be JSON" }, 400); }
  if (!body || typeof body !== "object" || Array.isArray(body)) return json({ ok: false, error: "body must be a JSON object" }, 400);

  for (const k of ["height", "miners", "peers"]) {
    if (body[k] !== undefined && body[k] !== null && intOrNull(body[k]) === null) {
      return json({ ok: false, error: `${k} must be a non-negative integer` }, 400);
    }
  }
  const nodeId = body.node_id === undefined ? "" : String(body.node_id);
  if (nodeId.length > 128 || /[^\w.:-]/.test(nodeId)) return json({ ok: false, error: "bad node_id" }, 400);
  const version = body.version === undefined ? "" : String(body.version).slice(0, 64);

  let type = body.type, addr = "";
  const hostRaw = typeof body.host === "string" ? body.host.trim().toLowerCase() : "";
  let ipRaw = typeof body.ip === "string" ? body.ip.trim() : "";
  if (type !== undefined && type !== "ip" && type !== "tunnel") return json({ ok: false, error: "type must be ip or tunnel" }, 400);
  if (!type) type = hostRaw ? "tunnel" : "ip";
  if (type === "tunnel") {
    if (!hostRaw || ipRaw) return json({ ok: false, error: "tunnel register needs host and no ip" }, 400);
    if (/[/@:\s]/.test(hostRaw) || !isValidHostname(hostRaw)) return json({ ok: false, error: "host must be a public hostname (no scheme/path/IP/localhost)" }, 400);
    addr = hostRaw;
  } else {
    if (hostRaw) return json({ ok: false, error: "ip register must not send host" }, 400);
    if (!ipRaw) ipRaw = request.headers.get("CF-Connecting-IP") || "";
    if (!isPublicIP(ipRaw)) return json({ ok: false, error: "ip must be a public IP address" }, 400);
    addr = ipRaw;
  }

  const wsPort = type === "ip" ? validPort(body.ws_port, WS_PORT) : 443;
  const p2pPort = type === "ip" ? validPort(body.p2p_port, P2P_PORT) : 0;
  if (type === "ip" && (!wsPort || !p2pPort || wsPort === p2pPort)) {
    return json({ ok: false, error: "ws_port/p2p_port must be 1024-65535, distinct, and not 8085" }, 400);
  }

  const sig = await verifySignature(body, type, addr);
  if (sig.error) return json({ ok: false, error: sig.error }, 403);

  const key = type === "tunnel" ? "host:" + addr : addr;
  const pool = await loadPool(env);
  const existing = pool.get(key);
  if (sig.signed && existing?.pubkey && existing.pubkey !== sig.pubkey) {
    return json({ ok: false, error: "pubkey does not match pinned key for this node" }, 403);
  }
  const t = now();
  if (t - (state.lastRegister.get(key) || 0) < REGISTER_MIN_MS || t - (state.lastRegisterFail.get(key) || 0) < REGISTER_FAIL_MS) {
    return json({ ok: false, error: "already registered recently, try again later" }, 429);
  }

  const probe = await probeRetry(() => (type === "tunnel" ? probeTunnel(addr) : probeIp(addr, wsPort)));
  if (!probe.ok) {
    state.lastRegisterFail.set(key, now());
    const hint = type === "tunnel" ? "https://<host>/healthz" : "http://<ip>:<ws_port>/healthz or :8085/health";
    return json({ ok: false, error: `node did not answer the Munex probe (${hint})` }, 502);
  }
  state.lastRegister.set(key, now());
  state.lastRegisterFail.delete(key);
  const e = upsert(pool, type, addr, existing?.seed ? "seed" : "register", { ws_port: wsPort, p2p_port: p2pPort, node_id: nodeId, version });
  if (!e.seed) e.source = "register";
  e.last_ok = now(); e.last_heartbeat = now(); e.fails = 0; e.probed = true;
  if (sig.signed) e.pubkey = sig.pubkey;
  applyStats(e, probe.stats, type === "tunnel" ? "tunnel-health" : "api");
  applyStats(e, { height: intOrNull(body.height), miners: intOrNull(body.miners), peers: intOrNull(body.peers), version, node_id: nodeId }, sig.signed ? "signed-heartbeat" : "heartbeat");
  await savePool(env);
  const nodes = servedList(pool);
  return json({ ok: true, node: nodes.find((n) => (type === "tunnel" ? n.host === addr : n.ip === addr)) || null, count: nodes.length });
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
function htmlPage(nodes) {
  const rows = nodes.map((n) => `<tr><td>${esc(n.seed ? "seed" : n.type)}</td><td>${esc(n.host || n.ip)}</td>` +
    `<td>${n.online ? "online" : "listed"}</td><td>${esc(n.height ?? "-")}</td><td>${esc(n.miners ?? "-")}</td>` +
    `<td>${esc(n.peers ?? "-")}</td><td>${esc(n.ws_url)}</td><td>${esc(n.p2p_ws || n.p2p)}</td><td>${esc(n.source)}</td></tr>`).join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<title>Munex Registry</title><style>body{font-family:system-ui,sans-serif;margin:2rem;background:#0b1020;color:#e8ecf8}` +
    `a{color:#7db4ff}table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #2a3355;padding:.45rem;text-align:left;font-size:.92rem}` +
    `.wrap{overflow-x:auto}</style></head><body><h1>Munex Registry</h1>` +
    `<p>${nodes.length} node(s). Testnet node discovery only. <a href="${SITE}">Munex website</a> · <a href="/nodes">JSON /nodes</a></p>` +
    `<div class="wrap"><table><thead><tr><th>Type</th><th>Address</th><th>Status</th><th>Height</th><th>Miners</th><th>Peers</th><th>Miner WS</th><th>P2P</th><th>Source</th></tr></thead>` +
    `<tbody>${rows || '<tr><td colspan="9">No nodes listed yet.</td></tr>'}</tbody></table></div></body></html>`;
}

async function ensureFresh(env, ctx) {
  const pool = await loadPool(env);
  if (pool.size === 0 || !state.lastRefresh) await refresh(env);
  else if (now() - state.lastRefresh > REFRESH_MIN_MS && ctx?.waitUntil) ctx.waitUntil(refresh(env));
  return state.pool;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (path === "/health" && request.method === "GET") {
      const pool = await loadPool(env);
      return json({ ok: true, version: "v8", nodes: servedList(pool).length, pool: pool.size, kv_bound: !!env?.REGISTRY_KV, last_refresh: state.lastRefresh || null, seed: seedIpOf(env) });
    }
    if ((path === "/register" || path === "/announce" || path === "/heartbeat") && request.method === "POST") return handleRegister(request, env);
    if (path === "/nodes" && request.method === "GET") {
      const nodes = servedList(await ensureFresh(env, ctx));
      return json({ nodes, count: nodes.length, updated_at: state.lastRefresh || null, seed: seedIpOf(env) });
    }
    if (path === "/" && request.method === "GET") {
      const nodes = servedList(await ensureFresh(env, ctx));
      if ((request.headers.get("Accept") || "").includes("application/json")) {
        return json({ nodes, count: nodes.length, updated_at: state.lastRefresh || null, seed: seedIpOf(env) });
      }
      return new Response(htmlPage(nodes), { headers: { ...CORS, "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
    }
    return json({ ok: false, error: "not found" }, 404);
  },
  async scheduled(_event, env, _ctx) { await refresh(env); },
};
