import { test } from "node:test";
import assert from "node:assert/strict";

const SEED = "62.83.173.198";
let seq = 0;
const ctx = { waitUntil: (p) => p.catch(() => {}) };
const resp = (status, obj) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });

function network({ ips = {}, tunnels = {} } = {}) {
  const calls = [];
  globalThis.fetch = async (url) => {
    const u = String(url);
    calls.push(u);
    let m = u.match(/^https:\/\/([^/]+)(\/\S*)?$/);
    if (m) {
      const n = tunnels[m[1]];
      if (!n || n.dead) throw new Error("refused " + u);
      const path = m[2] || "/";
      if (path === "/healthz") return resp(200, { status: "ok", service: n.service || "mcx-miner-ws" });
      if (path === "/health" && n.exposeHealth) return resp(200, { version: "64.3-PoSW", height: n.height, miners_active: n.miners, peers: n.peers, node_id: n.node_id });
      if (path === "/peers" && n.peersList) return resp(200, { peers: n.peersList });
      throw new Error("refused " + u);
    }
    m = u.match(/^http:\/\/([^/:]+|\[[^\]]+\]):(\d+)(\/\S*)?$/);
    if (!m) throw new Error("unexpected " + u);
    const ip = m[1].replace(/^\[|\]$/g, "").replace(/\.sslip\.io$/, "").replaceAll("-", "."), port = Number(m[2]), path = m[3] || "/";
    const n = ips[ip];
    if (!n || n.dead) throw new Error("refused " + u);
    if (path === "/healthz" && port === (n.wsPort || 8080) && !n.wsDead) return resp(200, { status: "ok", service: "mcx-miner-ws" });
    if (port === 8085 && !n.apiDead) {
      if (path === "/health") return resp(n.healthStatus || 200, { version: "64.3-PoSW", height: n.height, peers: n.peers, node_id: n.node_id });
      if (path === "/stats") return resp(200, { miners_active: n.miners, height: n.height });
      if (path === "/peers") return resp(200, { peers: n.peersList || [] });
    }
    throw new Error("refused " + u);
  };
  return calls;
}

async function load(env = {}) {
  const worker = (await import(`./worker.js?t=${++seq}`)).default;
  const call = async (path, init) => {
    const r = await worker.fetch(new Request("https://registry.example" + path, init), env, ctx);
    const text = await r.text();
    let body = null; try { body = JSON.parse(text); } catch { /* html */ }
    return { status: r.status, headers: r.headers, body, text };
  };
  return {
    worker, env,
    get: (p, headers) => call(p, { headers }),
    post: (obj) => call("/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(obj) }),
    refresh: () => worker.scheduled({}, env, ctx),
  };
}
const seedNet = (extra = {}) => ({ [SEED]: { height: 918, miners: 9, peers: 2, node_id: "seed1", ...extra } });

test("static seed IP listed with API stats, no duckdns", async () => {
  const calls = network({ ips: seedNet() });
  const w = await load();
  await w.refresh();
  const r = await w.get("/nodes");
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("access-control-allow-origin"), "*");
  const seed = r.body.nodes.find((n) => n.ip === SEED);
  assert.ok(seed, JSON.stringify(r.body));
  assert.deepEqual([seed.seed, seed.type, seed.online, seed.height, seed.miners, seed.peers], [true, "ip", true, 918, 9, 2]);
  assert.equal(seed.ws_url, `ws://${SEED}:8080/ws`);
  assert.equal(seed.p2p, `${SEED}:8081`);
  assert.equal(seed.id, "seed1");
  assert.ok(!calls.some((c) => c.includes("duckdns")));
});

test("dead seed still listed, honestly offline", async () => {
  network({ ips: {} });
  const w = await load();
  await w.refresh();
  const seed = (await w.get("/nodes")).body.nodes.find((n) => n.ip === SEED);
  assert.ok(seed); assert.equal(seed.online, false); assert.equal(seed.probed, false); assert.equal(seed.height, null);
});

test("tunnel register: trycloudflare + heartbeat stats; custom host probe-proven", async () => {
  network({ ips: seedNet(), tunnels: {
    "abc-def.trycloudflare.com": {},
    "node.example.org": {},
    "fake.example.org": { service: "not-munex" },
  } });
  const w = await load();
  let r = await w.post({ type: "tunnel", host: "abc-def.trycloudflare.com", height: 900, miners: 3, peers: 1, version: "64.3-PoSW", node_id: "tun1" });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.node.ws_url, "wss://abc-def.trycloudflare.com/ws");
  assert.equal(r.body.node.p2p_ws, "wss://abc-def.trycloudflare.com/p2p");
  assert.equal(r.body.node.p2p, "");
  assert.deepEqual([r.body.node.height, r.body.node.miners, r.body.node.peers, r.body.node.stats_source], [900, 3, 1, "heartbeat"]);
  r = await w.post({ type: "tunnel", host: "node.example.org", height: 901 });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  r = await w.post({ type: "tunnel", host: "fake.example.org" });
  assert.equal(r.status, 502);
  const hosts = (await w.get("/nodes")).body.nodes.map((n) => n.host);
  assert.ok(!hosts.includes("fake.example.org"));
});

test("tunnel stats from exposed https /health", async () => {
  network({ ips: seedNet(), tunnels: { "x.trycloudflare.com": { exposeHealth: true, height: 777, miners: 4, peers: 2 } } });
  const w = await load();
  const r = await w.post({ host: "x.trycloudflare.com" });
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.node.height, r.body.node.miners, r.body.node.peers, r.body.node.stats_source], [777, 4, 2, "tunnel-health"]);
});

test("IP register public ok; private/loopback/link-local/CGNAT rejected without probing", async () => {
  const calls = network({ ips: { ...seedNet(), "45.33.22.13": { height: 500, miners: 2, peers: 1 } } });
  const w = await load();
  for (const ip of ["192.168.1.9", "127.0.0.1", "169.254.169.254", "100.64.0.1", "10.0.0.5", "::1", "fe80::1"]) {
    const r = await w.post({ type: "ip", ip });
    assert.equal(r.status, 400, ip);
  }
  assert.ok(!calls.some((c) => /192\.168|169\.254|127\.0/.test(c)), calls.join(","));
  const r = await w.post({ type: "ip", ip: "45.33.22.13" });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual([r.body.node.height, r.body.node.miners, r.body.node.peers], [500, 2, 1]);
});

test("peer crawl from seed and any node: IP + tunnel, private/dead skipped, second level found", async () => {
  network({
    ips: {
      ...seedNet({ peersList: [
        { node_id: "a", url: "45.33.22.12:8081" },
        { node_id: "t", p2p_ws: "wss://crawled.trycloudflare.com/p2p" },
        { node_id: "p", url: "192.168.1.9:8081" },
        { node_id: "d", url: "45.33.22.99:8081" },
      ] }),
      "45.33.22.12": { height: 910, miners: 1, peers: 1, peersList: [{ url: "45.33.22.14:8081" }] },
      "45.33.22.14": { height: 911, miners: 1, peers: 1 },
      "45.33.22.15": { height: 912, miners: 1, peers: 1 },
    },
    tunnels: { "crawled.trycloudflare.com": { peersList: [{ url: "45.33.22.15:8081" }] } },
  });
  const w = await load();
  await w.refresh();
  const nodes = (await w.get("/nodes")).body.nodes;
  const byIp = Object.fromEntries(nodes.map((n) => [n.ip, n]));
  assert.equal(byIp["45.33.22.12"]?.source, "crawl");
  assert.equal(byIp["45.33.22.12"]?.height, 910);
  assert.ok(byIp["45.33.22.14"], "second-level IP peer");
  assert.ok(byIp["45.33.22.15"], "peer learned via tunnel /peers");
  assert.ok(!byIp["192.168.1.9"] && !byIp["45.33.22.99"]);
  const tun = nodes.find((n) => n.host === "crawled.trycloudflare.com");
  assert.deepEqual([tun?.type, tun?.source, tun?.p2p_ws], ["tunnel", "crawl", "wss://crawled.trycloudflare.com/p2p"]);
});

test("stale drop: grace 1 fail, hidden at 2, dropped at 3", async () => {
  const ips = { ...seedNet(), "45.33.22.20": { height: 100, miners: 1, peers: 0 } };
  network({ ips });
  const w = await load();
  assert.equal((await w.post({ ip: "45.33.22.20" })).status, 200);
  ips["45.33.22.20"].dead = true;
  await w.refresh();
  let n = (await w.get("/nodes")).body.nodes.find((x) => x.ip === "45.33.22.20");
  assert.ok(n && n.online === false, "one grace failure, listed offline");
  await w.refresh();
  assert.ok(!(await w.get("/nodes")).body.nodes.some((x) => x.ip === "45.33.22.20"), "hidden at fails=2");
  await w.refresh();
  ips["45.33.22.20"].dead = false;
  await w.refresh();
  assert.ok(!(await w.get("/nodes")).body.nodes.some((x) => x.ip === "45.33.22.20"), "dropped at fails=3, not resurrected");
});

test("SSRF host rejects: localhost/internal/local/path/IP-as-host, never fetched", async () => {
  const calls = network({ ips: seedNet() });
  const w = await load();
  for (const host of ["localhost", "metadata.google.internal", "node.local", "a.trycloudflare.com/evil", "45.33.22.1", "user@x.trycloudflare.com", "x.trycloudflare.com:8080"]) {
    const r = await w.post({ type: "tunnel", host });
    assert.equal(r.status, 400, host + " " + JSON.stringify(r.body));
  }
  assert.ok(!calls.some((c) => /localhost|metadata|node\.local/.test(c)), calls.join(","));
});

test("ports: privileged/api/equal rejected, custom ws accepted", async () => {
  network({ ips: { ...seedNet(), "45.33.22.21": { height: 1, miners: 0, peers: 0, wsPort: 18080 } } });
  const w = await load();
  assert.equal((await w.post({ ip: "45.33.22.21", ws_port: 80 })).status, 400);
  assert.equal((await w.post({ ip: "45.33.22.21", p2p_port: 8085 })).status, 400);
  assert.equal((await w.post({ ip: "45.33.22.21", ws_port: 9000, p2p_port: 9000 })).status, 400);
  const r = await w.post({ ip: "45.33.22.21", ws_port: 18080, p2p_port: 18081 });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.node.ws_url, "ws://45.33.22.21:18080/ws");
  assert.equal(r.body.node.p2p, "45.33.22.21:18081");
});

test("Ed25519 signed heartbeat verifies, bad sig and pinned-key swap rejected", async () => {
  network({ ips: seedNet(), tunnels: { "signed.trycloudflare.com": {} } });
  const w = await load();
  const mk = async () => {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const pub = Buffer.from(await crypto.subtle.exportKey("raw", kp.publicKey)).toString("base64");
    return { kp, pub };
  };
  const body = { type: "tunnel", host: "signed.trycloudflare.com", node_id: "s1", timestamp: Date.now(), height: 42, miners: 1, peers: 2, version: "64.3-PoSW" };
  const canonical = ["munex-registry-v8", "tunnel", body.host, "s1", body.timestamp, 42, 1, 2, "64.3-PoSW"].join("\n");
  const a = await mk();
  const sig = Buffer.from(await crypto.subtle.sign("Ed25519", a.kp.privateKey, new TextEncoder().encode(canonical))).toString("base64");
  let r = await w.post({ ...body, pubkey: a.pub, signature: sig });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.node.stats_source, "signed-heartbeat");
  const b = await mk();
  const sigB = Buffer.from(await crypto.subtle.sign("Ed25519", b.kp.privateKey, new TextEncoder().encode(canonical))).toString("base64");
  r = await w.post({ ...body, pubkey: b.pub, signature: sigB });
  assert.equal(r.status, 403, "pinned key swap");
  r = await w.post({ ...body, host: "signed.trycloudflare.com", pubkey: a.pub, signature: Buffer.alloc(64).toString("base64") });
  assert.equal(r.status, 403, "bad signature");
});

test("heartbeat expiry 15min drops registered entry even if probe answers", async () => {
  network({ ips: { ...seedNet(), "45.33.22.30": { height: 5, miners: 1, peers: 0 }, "45.33.22.31": { height: 5, miners: 1, peers: 0 } } });
  const old = Date.now() - 16 * 60_000;
  const entry = (ip, hb) => ({ ip, source: "register", last_ok: Date.now(), last_heartbeat: hb, fails: 0, probed: true });
  const store = new Map([["pool:v2", JSON.stringify([entry("45.33.22.30", old), entry("45.33.22.31", Date.now())])]]);
  const env = { REGISTRY_KV: { get: async (k) => store.get(k) || null, put: async (k, v) => store.set(k, v) } };
  const w = await load(env);
  await w.refresh();
  const ips = (await w.get("/nodes")).body.nodes.map((n) => n.ip);
  assert.ok(!ips.includes("45.33.22.30"), ips.join(","));
  assert.ok(ips.includes("45.33.22.31"));
});

test("HTML page, health, KV persistence across isolates", async () => {
  network({ ips: seedNet(), tunnels: { "kv.trycloudflare.com": {} } });
  const store = new Map();
  const env = { REGISTRY_KV: { get: async (k) => store.get(k) || null, put: async (k, v) => store.set(k, v) } };
  const w = await load(env);
  assert.equal((await w.post({ host: "kv.trycloudflare.com", height: 10 })).status, 200);
  const health = await w.get("/health");
  assert.deepEqual([health.body.ok, health.body.kv_bound, health.body.seed], [true, true, SEED]);
  const page = await w.get("/");
  assert.match(page.headers.get("content-type"), /text\/html/);
  assert.match(page.text, /Munex Registry/);
  assert.match(page.text, /munex-coin\.pages\.dev/);
  assert.match(page.text, /kv\.trycloudflare\.com/);
  const w2 = await load(env);
  const nodes = (await w2.get("/nodes")).body.nodes;
  assert.ok(nodes.some((n) => n.host === "kv.trycloudflare.com"), JSON.stringify(nodes));
  assert.ok(nodes.some((n) => n.ip === SEED));
});
