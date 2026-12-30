// El código de un proyecto con un WAF de verdad: node test/around.mjs <waf>. La app es inventada: manda sus cuerpos
// tapados (`TAPADO.<semilla>.<datos>`) y solo el código sabe abrirlos.
import { execFile, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.title = "waf-test-around";
const WAF = process.argv[2];
const dir = mkdtempSync(join(tmpdir(), "around-"));
const config = join(dir, "waf.toml");
let failed = 0;
const ok = (name, good, got) => (good ? console.log(`ok   ${name}`) : (failed++, console.log(`FALLA ${name}`, got ?? "")));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (b) => createHash("sha256").update(b).digest("hex");

// lo mismo que hace `crypto.xor`, para comparar
function xor(data, seed) {
  const s = [0, 4, 8, 12].map((i) => seed.readUInt32LE(i));
  const out = Buffer.from(data), rot = (x, k) => ((x << k) | (x >>> (32 - k))) >>> 0;
  for (let i = 0; i < out.length; i += 4) {
    const key = Math.imul(rot(Math.imul(s[1], 5) >>> 0, 7), 9) >>> 0, t = (s[1] << 9) >>> 0;
    s[2] = (s[2] ^ s[0]) >>> 0; s[3] = (s[3] ^ s[1]) >>> 0; s[1] = (s[1] ^ s[2]) >>> 0; s[0] = (s[0] ^ s[3]) >>> 0; s[2] = (s[2] ^ t) >>> 0; s[3] = rot(s[3], 11);
    for (let k = 0; k < 4 && i + k < out.length; k++) out[i + k] ^= (key >>> (8 * k)) & 255;
  }
  return out;
}
const KEY = "clave-de-prueba";
const seedOf = (nonce) => createHash("sha256").update(KEY).update(nonce).digest().subarray(0, 16);
const close = (text) => { const n = randomBytes(16); return `TAPADO.${n.toString("base64url")}.${xor(Buffer.from(text), seedOf(n)).toString("base64url")}`; };
const open = (text) => { const [m, n, d] = text.split("."); return m === "TAPADO" ? xor(Buffer.from(d, "base64url"), seedOf(Buffer.from(n, "base64url"))).toString() : `sin tapar: ${text}`; };

const PEOPLE = {
  ana: { userId: 1, customerId: "c1" },
  leo: { userId: 2, customerId: "c1" },
  poca: { userId: 3, customerId: "c3", limits: { requestsPerMinute: 5 } },
  libre: { userId: 4, customerId: "c4", limits: { requestsPerMinute: false, attacksBeforeBlock: false } },
  mala: { userId: 5, customerId: "c5" },
  socia: { userId: 6, customerId: "c5" },
};
let whoDown = false, hits = 0, dropped = 0;
const seen = [];
const app = http.createServer(async (req, res) => {
  req.on("error", () => {});
  const parts = [];
  for await (const p of req) parts.push(p);
  const body = Buffer.concat(parts);
  if (req.url === "/quien") {
    if (whoDown) return res.writeHead(500).end();
    const who = PEOPLE[JSON.parse(body).token];
    return res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(who ? { found: true, ttlSeconds: 1, ...who } : { found: false }));
  }
  hits++;
  seen.push({ url: req.url, headers: req.headers, body: body.toString() });
  if (req.url === "/lenta") { res.on("close", () => !res.writableFinished && dropped++); await wait(1500); }
  if (req.url === "/stream") {
    res.writeHead(200, { "content-type": "text/plain" });
    for (let i = 0; i < 3; i++) (res.write(`${i}`), await wait(120));
    return res.end();
  }
  if (req.url === "/nada") return res.writeHead(204).end();
  const status = +(/^\/e(\d+)/.exec(req.url)?.[1] ?? 200);
  res.writeHead(status, [["set-cookie", "a=1"], ["set-cookie", "b=2"], ["content-type", "application/json"]]);
  res.end(JSON.stringify({ size: body.length, sha: sha(body), headers: req.headers }));
});
app.on("upgrade", (req, s) => { s.on("error", () => {}); s.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); s.on("data", (d) => s.write(`eco:${d}`)); });
await new Promise((r) => app.listen(5881, "127.0.0.1", r));

const apps = [["a", "5881", 'on_failure="reject"\nblock_reach="customer"\nsign=true\nbody="deny"\nflood_per_minute=60\n[apps.identity]\npath="/quien"\n'], ["b", "5881", ""], ["caida", "5889", ""]];
writeFileSync(config, `proxy_listen="127.0.0.1:5880"\ncheck_listen="127.0.0.1:5882"\ndata_dir="${dir}/data"\nlists="${dir}"\n[cloud]\nurl="http://127.0.0.1:1"\n` + apps.map(([id, port, more]) => `[[apps]]\nid="${id}"\nname="${id}"\nhosts=["${id}.co"]\nupstream="127.0.0.1:${port}"\n${more}`).join(""));
writeFileSync(join(dir, "tor.txt"), "66.6.6.6\n");

const CODE = `
const seedOf = (nonce) => crypto.sha256(bytes(secrets.get('CLAVE'), nonce)).slice(0, 16);
export function onRequest(request) {
  if (request.path === '/rota') nada();
  if (request.path === '/apartar') { memory.ip.add('cupo', 1, 60); request.state.held = true; }
  if (request.path === '/lenta') { memory.key('lenta', 1).set('va', 1, 60); request.state.slow = true; }
  if (request.body?.startsWith('TAPADO.')) {
    const [, nonce, data] = request.body.split('.');
    const plain = crypto.xor(data.fromBase64url(), 'xoshiro128**', seedOf(nonce.fromBase64url()));
    if (!plain.isJson()) return respond(400, { error: 'no se pudo abrir' });
    request.state.closed = true;
    request.readResponse = true;
    request.body = plain;
    request.headers['content-type'] = 'application/json';
  }
  if (request.path === '/intento') {
    const { total, expiresIn } = memory.key('correo', request.body.json().correo).add('n', 1, 60);
    if (total > 3) return respond(429, { error: 'espera', expiresIn }, { 'Retry-After': expiresIn });
  }
  if (request.path === '/quien-soy') return respond(200, { user: request.user?.userId ?? null, trusted: request.trusted, size: request.size, client: memory.client === null });
  if (request.path === '/por-cliente') return respond(200, String(memory.client.add('n', 1, 60).total));
}
export function onResponse(request, response) {
  if (response.aborted) { if (request.state.slow) memory.key('lenta', 1).set('va', 'se fue', 60); return; }
  if (request.path === '/rota-al-volver') nada();
  if (response.source === 'waf' && response.rule) {
    response.status = 418;
    response.headers['content-type'] = 'application/json';
    response.body = bytes(JSON.stringify({ rule: response.rule, until: response.until, path: request.path }));
  }
  response.headers['x-de'] = response.source;
  if (request.state.closed) {
    const nonce = crypto.random(16);
    response.body = bytes('TAPADO.', nonce.toBase64url(), '.', crypto.xor(response.body, 'xoshiro128**', seedOf(nonce)).toBase64url());
    response.headers['content-type'] = 'application/x-tapado';
  }
}`;
const garita = (args, input) => new Promise((r) => {
  const p = execFile(WAF, [...args, "--config", config], (e, out, err) => r({ code: e ? e.code : 0, out, err }));
  p.stdin.end(input ?? "");
});
const put = async (id, code) => (writeFileSync(join(dir, "code.js"), code), garita(["script", id, join(dir, "code.js")]));
let turn = 0;
const fresh = () => `8.${turn >> 8}.${turn++ & 255}.1`;
const go = (path, { id = "a", ip = fresh(), method, body, headers = {}, cut } = {}) => new Promise((resolve) => {
  const req = http.request({ port: 5880, host: "127.0.0.1", path, method: method ?? (body === undefined ? "GET" : "POST"), headers: { host: `${id}.co`, "x-real-ip": ip, ...headers }, agent: false }, (res) => {
    const parts = [], times = [];
    res.on("data", (d) => (parts.push(d), times.push(Date.now())));
    const end = () => { const text = Buffer.concat(parts).toString(); let json; try { json = JSON.parse(text); } catch {} resolve({ status: res.statusCode, headers: res.headers, raw: res.rawHeaders, text, json, times }); };
    res.on("end", end); res.on("error", end);
  });
  req.on("error", () => resolve({ status: 0 }));
  if (cut) setTimeout(() => req.destroy(), cut);
  if (Array.isArray(body)) (body.forEach((b) => req.write(b)), req.end()); else req.end(body);
});
const as = (token, more) => ({ ...more, headers: { authorization: `Bearer ${token}`, ...more?.headers } });
const start = async () => {
  const waf = spawn(WAF, [config], { stdio: ["ignore", "ignore", "inherit"] });
  for (let i = 0; i < 200 && (await go("/", { id: "b" })).status !== 200; i++) await wait(50);
  return waf;
};
const stop = (waf) => new Promise((r) => (waf.on("exit", r), waf.kill("SIGTERM")));

let waf = await start();
try {
  let r = await go("/x", { id: "a", body: "hola", headers: { "x-waf-secret": "falso", "x-waf-otro": "1" } });
  const key = readFileSync(join(dir, "data/identity/a.key"), "utf8").trim();
  ok("firma lo que manda a la app, y nadie de afuera puede", r.json.headers["x-waf-secret"] === key && !r.json.headers["x-waf-otro"], r.json);
  ok("sin prenderlo no firma", !(await go("/", { id: "b" })).json.headers["x-waf-secret"]);

  r = await put("a", CODE);
  const rules = (app) => new Promise((resolve, reject) => {
    const req = http.request({ socketPath: join(dir, "data/panel.sock"), path: "/rules", method: "POST", headers: { host: "waf", "x-client": "127.0.0.1" } }, async (res) => {
      let text = "";
      for await (const part of res) text += part;
      try { resolve(JSON.parse(text)); } catch { reject(new Error(text)); }
    });
    req.on("error", reject).end(JSON.stringify({ app }));
  });
  ok("garita script", r.code === 0, r);
  r = await put("a", "export function onRequest() {\n  hola(\n}");
  ok("uno mal escrito no se pone, y dice dónde", r.code === 1 && /No quedó puesto/.test(r.err), r);
  r = await go("/x", { body: close("{}") });
  ok("sin su secreto no puede abrir: no pasa", r.status === 418 && r.json.rule === "code-failed", r);
  r = await garita(["secret", "set", "a", "CLAVE"], `${KEY}\n`);
  ok("garita secret", r.code === 0 && (await garita(["secret", "list", "a"])).out === "CLAVE\n", r);
  ok("el secreto no queda a la vista", !readFileSync(join(dir, "data/audit.jsonl"), "utf8").includes(KEY));

  // abrir y cerrar
  const text = JSON.stringify({ nombre: "Ñandú", n: 5 });
  r = await go("/x", { body: close(text) });
  let back = JSON.parse(open(r.text));
  ok("la app recibe el cuerpo abierto", back.sha === sha(text) && back.size === Buffer.byteLength(text) && back.headers["content-type"] === "application/json", back);
  ok("quien pidió recibe la respuesta tapada", r.headers["content-type"] === "application/x-tapado" && +r.headers["content-length"] === r.text.length, r.headers);
  ok("sin perder encabezados repetidos", r.headers["set-cookie"]?.length === 2, r.headers);
  const big = JSON.stringify({ x: "a".repeat(5 << 20) });
  r = await go("/x", { body: close(big) });
  ok("5 MB", JSON.parse(open(r.text)).sha === sha(big));
  const pieces = close(text).match(/.{1,7}/g);
  r = await go("/x", { body: pieces, headers: { "transfer-encoding": "chunked" } });
  ok("en trozos", JSON.parse(open(r.text)).sha === sha(text), r);
  r = await go("/x", { body: "TAPADO.AAAA.BBBB" });
  ok("uno ilegible lo contesta el código", r.status === 400 && r.json.error === "no se pudo abrir" && r.headers["x-de"] === "waf", r);
  const attack = JSON.stringify({ q: "1' UNION SELECT password FROM users--" });
  let before = hits;
  r = await go("/x", { body: close(attack) });
  ok("el ataque se busca en lo abierto, y el rechazo va tapado", r.status === 418 && JSON.parse(open(r.text)).rule && hits === before, r);
  r = await go("/x?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", { body: close("{}") });
  ok("un ataque en la URL, también tapado", r.status === 418 && open(r.text).startsWith("{"), r);

  // lo que no se toca
  r = await go("/x", { body: "hola" });
  ok("un cuerpo que no es suyo pasa igual", r.json.sha === sha("hola") && r.headers["x-de"] === "app", r);
  const file = randomBytes(3 << 20);
  r = await go("/x", { body: file, headers: { "content-type": "image/png" } });
  ok("un archivo pasa sin guardarse", r.json?.sha === sha(file), r);
  r = await go("/stream");
  ok("lo que llega por partes sale por partes", r.text === "012" && r.times.at(-1) - r.times[0] > 100, r);
  r = await go("/nada");
  ok("204", r.status === 204 && r.text === "" && r.headers["x-de"] === "app", r);
  r = await go("/x", { method: "HEAD" });
  ok("HEAD", r.status === 200 && r.text === "" && r.headers["x-de"] === "app", r);
  r = await new Promise((resolve) => {
    const s = net.connect(5880, "127.0.0.1", () => s.write(`GET /ws HTTP/1.1\r\nHost: a.co\r\nX-Real-IP: ${fresh()}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`));
    let all = "";
    s.on("data", (d) => { all += d; if (/\r\n\r\n$/.test(all)) s.write("hola"); if (all.endsWith("eco:hola")) (s.destroy(), resolve(all)); });
    s.on("error", () => resolve(all)); setTimeout(() => (s.destroy(), resolve(all)), 3000);
  });
  ok("WebSocket", r.endsWith("eco:hola"), r);

  // memoria
  const tries = await Promise.all(Array.from({ length: 12 }, () => go("/intento", { body: '{"correo":"a@b.co"}' })));
  ok("12 a la vez desde IP distintas: pasan 3", tries.filter((t) => t.status === 200).length === 3 && tries.filter((t) => t.status === 429 && +t.headers["retry-after"] > 0).length === 9, tries.map((t) => t.status));
  ok("otro correo sigue", (await go("/intento", { body: '{"correo":"c@d.co"}' })).status === 200);
  r = await garita(["memory", "a", "a@b.co"]);
  ok("garita memory", /key correo a@b\.co\n +n: 12/.test(r.out), r);
  r = await garita(["forget", "a", "key correo a@b.co"]);
  ok("garita forget lo desbloquea", r.code === 0 && (await go("/intento", { body: '{"correo":"a@b.co"}' })).status === 200, r);
  r = [await go("/por-cliente", as("ana")), await go("/por-cliente", as("leo"))].map((x) => x.text);
  ok("dos usuarios del mismo cliente comparten su memoria", r.join() === "1,2", r);
  r = await go("/quien-soy", as("ana"));
  ok("sabe quién es", r.json.user === 1 || r.json.user === "1", r);
  r = await go("/quien-soy");
  ok("sin sesión no hay cliente", r.json.user === null && r.json.client === true && r.json.size === 0, r);
  before = dropped;
  await go("/lenta", { cut: 300 });
  await wait(300);
  ok("si cuelgan, el código se entera", /se fue/.test((await garita(["memory", "a", "lenta"])).out));

  // cuando algo falla
  before = hits;
  r = await go("/rota");
  ok("el código falla: no pasa", r.status === 418 && r.json.rule === "code-failed" && hits === before, r);
  r = await go("/rota-al-volver");
  ok("falla al volver: 502", r.status === 502, r);
  whoDown = true;
  r = await go("/x", as("nadie-sabe"));
  ok("no se sabe de quién es: no pasa", r.status === 418 && r.json.rule === "identity-failed", r);
  ok("sin sesión no hay nada que preguntar", (await go("/x")).status === 200);
  whoDown = false;
  ok("cuando vuelve, pasa", (await go("/x", as("nadie-sabe"))).status === 200);
  await put("caida", CODE);
  r = await go("/x", { id: "caida" });
  ok("la app caída la explica el código", r.status === 418 && r.json.rule === "upstream", r);
  await put("b", "export function onRequest(r) { if (r.path === '/rota') nada(); r.headers['x-paso'] = 'si' }");
  r = await go("/rota", { id: "b", body: "igual" });
  ok("sin pedir que se rechace, un fallo deja pasar lo original", r.status === 200 && r.json.sha === sha("igual") && !r.json.headers["x-paso"], r);
  ok("y lo bueno cambia el encabezado", (await go("/", { id: "b" })).json.headers["x-paso"] === "si");

  // bloqueos
  r = await go("/x", { ip: "66.6.6.6" });
  ok("Tor, con su nombre", r.json?.rule === "tor", r);
  await garita(["block", "9.9.9.9", "1h"]);
  r = await go("/x", { ip: "9.9.9.9" });
  ok("IP bloqueada, con hasta cuándo", r.json?.rule === "blocked-ip" && r.json.until > Date.now(), r);
  await garita(["trust", "9.9.9.10"]);
  r = await go("/quien-soy", { ip: "9.9.9.10", body: "hola" });
  ok("una de confianza también pasa por el código", r.json.trusted === true && r.json.size === 4, r);
  const ip = fresh();
  await go("/x", as("mala", { ip }));
  await go("/.env", as("mala", { ip }));
  r = await go("/x", as("socia"));
  ok("el bloqueo se lleva al cliente completo", r.json?.rule === "blocked-account", r);

  // límites de cada cuenta
  const poor = fresh(), rich = fresh();
  r = [];
  for (let i = 0; i < 7; i++) r.push((await go("/x", as("poca", { ip: poor }))).status);
  ok("su propio límite", r.join() === "200,200,200,200,200,418,418", r);
  r = [];
  for (let i = 0; i < 90; i++) r.push((await go("/x", as("libre", { ip: rich }))).status);
  ok("sin límite", r.every((s) => s === 200), r.join());
  for (let i = 0; i < 4; i++) await go("/.env", as("libre", { ip: rich }));
  ok("se le rechaza el ataque y no se bloquea", (await go("/.env", as("libre", { ip: rich }))).status === 418 && (await go("/x", as("libre", { ip: rich }))).status === 200);

  // reinicio
  for (let i = 0; i < 80; i++) await go("/x");
  r = await rules("a");
  ok("el panel sabe qué funciones trae y cuánto tardan", r.code?.request && r.code.response && r.costs.ns["on-request"] > 0 && r.costs.ns["on-response"] > 0, { code: r.code, ns: r.costs?.ns });
  await garita(["script", "caida", "off"]);
  r = await rules("caida");
  ok("sin código no las trae", r.rules.length > 0 && r.code === null, r.code);
  await stop(waf);
  waf = await start();
  r = await garita(["memory", "a", "a@b.co"]);
  ok("la memoria sobrevive un reinicio", /n: 1/.test(r.out), r);
  r = await go("/x", { body: close(text) });
  ok("el código y su secreto también", r.status === 200 && JSON.parse(open(r.text)).sha === sha(text), r);
  await garita(["script", "a", "off"]);
  r = await go("/x", { body: close(text) });
  ok("al quitarlo, nada se toca", r.json?.size > 0 && !r.headers["x-de"], r);
} catch (e) {
  failed++;
  console.log("FALLA", e);
} finally {
  waf.kill("SIGKILL");
  app.closeAllConnections();
  app.close();
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `${failed} fallas` : "todo bien");
process.exit(failed ? 1 : 0);
