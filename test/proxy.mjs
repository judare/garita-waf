// Prueba del proxy con un servidor real detrás: `node test/proxy.mjs <binario>`. Usa puertos propios y una carpeta temporal.
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { gunzipSync, gzipSync } from "node:zlib";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.title = "waf-test";
const sha = (b) => createHash("sha256").update(b).digest("hex");
// la ruta de identidad de la app
const asked = [];
let identityDown = false;
// cuántas atiende la app a la vez en /pagar
let running = 0, most = 0;
const PEOPLE = {
  ana: { userId: 1, userName: "Ana", customerId: "c1", customerName: "Tienda Uno", role: "admin", extra: { plan: "pro" }, ttlSeconds: 1 },
  mora: { userId: 2, customerId: "c2", block: "Suspendida" },
  rica: { userId: 5, userName: "Rica", customerId: "c5", risk: "high", riskReasons: ["nueva"], staff: false },
  viajera: { userId: 6, customerId: "c6" },
  vieja: { userId: 4, customerId: "c4", block: "Cerrada", ttlSeconds: 1 },
  caro: { userId: 11, customerId: "c1" },
  robot: { userId: 12, customerId: "c12", limits: { parallel: true } },
  aparte: { userId: 20, customerId: "c20" },
  nueva: { userId: 21, customerId: "c21" },
  tope: { userId: 3, customerId: "c3", limitPerMinute: 3 },
};
async function whoIs(req, res) {
  let text = "";
  for await (const p of req) text += p;
  const sent = JSON.parse(text);
  asked.push({ ...sent, secret: req.headers["x-waf-secret"], host: req.headers.host });
  await new Promise((r) => setTimeout(r, sent.token === "lento" ? 1500 : 30));
  if (identityDown) return res.writeHead(500).end();
  const who = PEOPLE[sent.token] ?? (sent.token === "lento" ? PEOPLE.ana : null);
  res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, data: who ? { found: true, ...who } : { found: false } }));
}
const app = http.createServer(async (req, res) => {
  req.on("error", () => {});
  if (req.url === "/stream") {
    res.writeHead(200, { "content-type": "application/x-ndjson" });
    for (let i = 0; i < 4; i++) (res.write(`${i}\n`), await new Promise((r) => setTimeout(r, 150)));
    return res.end();
  }
  if (req.url === "/interna/quien") return whoIs(req, res);
  if (/^\/e(401|403|500|503)/.test(req.url)) {
    for await (const _ of req);
    return res.writeHead(+req.url.slice(2, 5)).end();
  }
  if (req.url.startsWith("/pagar")) (running++, most = Math.max(most, running), await new Promise((r) => setTimeout(r, 400)), running--);
  if (req.url === "/filtra") {
    const body = gzipSync(JSON.stringify({ nombre: "Ana", password: "gato1234", relleno: "x".repeat(200_000) }));
    return res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip", "x-powered-by": "Express", "content-length": body.length }).end(body);
  }
  // quien cortó ya no espera respuesta
  if (req.destroyed) return;
  const parts = [];
  for await (const p of req) parts.push(p);
  const body = Buffer.concat(parts);
  res.writeHead(req.url === "/404" || req.url.startsWith("/falta/") ? 404 : 200, [["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"], ["content-type", "application/json"]]);
  res.end(JSON.stringify({ method: req.method, url: req.url, headers: req.headers, size: body.length, sha: sha(body) }));
});
app.on("upgrade", (req, socket) => {
  socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
  socket.on("data", (d) => socket.write(`eco:${d}`));
  socket.on("error", () => {});
});
await new Promise((r) => app.listen(5601, "127.0.0.1", r));

const dir = mkdtempSync(join(tmpdir(), "waf-"));
writeFileSync(join(dir, "waf.toml"), `proxy_listen="127.0.0.1:5600"\ncheck_listen="127.0.0.1:5602"\ndata_dir="${dir}/data"\nlists="${dir}"\n[cloud]\nurl="http://127.0.0.1:1"\n[[apps]]\nid="a"\nname="A"\nhosts=["a.co"]\nupstream="127.0.0.1:5601"\nbody="monitor"\n[[apps]]\nid="down"\nname="Caído"\nhosts=["down.co"]\nupstream="127.0.0.1:5699"\n[[apps]]\nid="fijo"\nname="Fijo"\nhosts=["fijo.co"]\n[[apps]]\nid="who"\nname="Con cuentas"\nhosts=["*.who.co", "who.co"]\nupstream="127.0.0.1:5601"\n[apps.identity]\npath="/interna/quien"\ntoken=["bearer","cookie:sid"]\ntimeout_ms=400\n`);
writeFileSync(join(dir, "tor.txt"), "66.6.6.6\n");
writeFileSync(join(dir, "vpn-nord.txt"), "79.1.1.0/24\n");
{
  // 4 días de uso normal, para que la red neuronal tenga de qué aprender
  const hour = 3_600_000, end = Math.floor(Date.now() / hour) - 24;
  mkdirSync(join(dir, "data/behavior"), { recursive: true });
  const near = (n, i, k) => Math.round(n * (0.6 + ((i * k) % 17) / 20));
  for (let i = 0; i < 360; i++) {
    const at = (Math.floor(end / 24) - (i % 4)) * 24 * hour + (i % 20) * hour;
    const row = { at, app: "who", of: `user h${i % 30}`, n: near(60, i, 7), peak: near(12, i, 5), ids: near(6, i, 3), routes: near(12, i, 11), writes: near(8, i, 13), ips: 1 + (i % 5 === 0), countries: 1, devices: 1, gap: 40_000, spread: near(90_000, i, 9) };
    appendFileSync(join(dir, `data/behavior/${Math.floor(at / 24 / hour)}.jsonl`), JSON.stringify(row) + "\n");
  }
}
// una ruta que ya se conoce
writeFileSync(join(dir, "data/fields.json"), JSON.stringify({ a: { "POST /perfil": { since: 1, last: Date.now(), quiet: 200, known: true, loose: false, fields: { nombre: 1, edad: 2 } } } }));
const waf = spawn(process.argv[2], [join(dir, "waf.toml")], { stdio: "inherit" });
process.on("exit", () => waf.kill());
// hasta que abra el puerto: con la máquina ocupada tarda más
const open = () => new Promise((done) => net.connect(5600, "127.0.0.1").on("connect", function () { this.destroy(); done(true); }).on("error", () => done(false)));
for (let i = 0; i < 100 && waf.exitCode === null && !(await open()); i++) await new Promise((r) => setTimeout(r, 100));
await new Promise((r) => setTimeout(r, 200));
if (waf.exitCode !== null) throw new Error("El WAF no arrancó");

const call = (path, { method = "GET", headers = {}, body, ip = "8.8.8.8", port = 5600, socketPath, host = "a.co", agent } = {}) =>
  new Promise((resolve, reject) => {
    const req = http.request({ ...(socketPath ? { socketPath } : { port, host: "127.0.0.1" }), path, method, agent, headers: { host, "x-real-ip": ip, "x-forwarded-for": `1.1.1.1, ${ip}`, ...headers } }, (res) => {
      const chunks = [], at = [];
      res.on("data", (d) => (chunks.push(d), at.push(Date.now())));
      res.on("end", () => { const text = Buffer.concat(chunks).toString(); resolve({ status: res.statusCode, headers: res.headers, text, bytes: Buffer.concat(chunks), json: () => JSON.parse(text), at }); });
      res.on("error", reject);
    });
    req.on("error", reject);
    if (Array.isArray(body)) { for (const b of body) req.write(b); req.end(); } else req.end(body);
  });
let failed = 0;
const ok = (name, pass, extra = "") => { if (!pass) failed++; console.log(pass ? "ok  " : "FALLA", name, pass ? "" : extra); };

try {
  let r = await call("/x?y=1&z=%C3%B1", { headers: { authorization: "Bearer x", connection: "upgrade" } });
  ok("pasa intacta", r.status === 200 && r.json().url === "/x?y=1&z=%C3%B1" && r.json().headers.authorization === "Bearer x", r.text);
  ok("Host y X-Forwarded-For iguales", r.json().headers.host === "a.co" && r.json().headers["x-forwarded-for"] === "1.1.1.1, 8.8.8.8", r.text);
  ok("dos Set-Cookie", r.headers["set-cookie"]?.length === 2);
  ok("el estado del upstream", (await call("/404")).status === 404);
  for (const [name, size, type] of [["pequeño", 900, "application/json"], ["justo en el tope", 65536, "application/json"], ["300 KB de texto", 300_000, "text/plain"], ["20 MB binario", 20_000_000, "application/octet-stream"]]) {
    const body = type === "application/octet-stream" ? randomBytes(size) : Buffer.from("a".repeat(size));
    r = await call("/up", { method: "POST", body, headers: { "content-type": type, "content-length": size } });
    ok(`cuerpo ${name}`, r.json().sha === sha(body) && r.json().headers["content-length"] === String(size), r.text.slice(0, 300));
  }
  const parts = Array.from({ length: 30 }, (_, i) => Buffer.from(String(i).repeat(5000)));
  r = await call("/up", { method: "POST", body: parts, headers: { "content-type": "application/json" } });
  ok("cuerpo en trozos", r.json().sha === sha(Buffer.concat(parts)), r.text.slice(0, 300));
  r = await call("/up", { method: "DELETE" });
  ok("DELETE sin cuerpo", r.json().method === "DELETE");
  r = await call("/stream");
  ok("streaming sin acumular", r.at.at(-1) - r.at[0] > 300, String(r.at));

  const ws = await new Promise((resolve) => {
    const s = net.connect(5600, "127.0.0.1", () => s.write("GET /ws HTTP/1.1\r\nHost: a.co\r\nX-Real-IP: 8.8.8.8\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"));
    let text = "", sent = false;
    s.on("data", (d) => { text += d; if (!sent && text.includes("\r\n\r\n")) (sent = true, s.write("hola")); if (text.includes("eco:hola")) (s.destroy(), resolve(text)); });
    setTimeout(() => resolve(text), 2000);
  });
  ok("WebSocket", ws.startsWith("HTTP/1.1 101") && ws.includes("eco:hola"), ws);

  ok("dominio ajeno", (await call("/", { host: "otro.co" })).status === 404);
  ok("upstream caído", (await call("/", { host: "down.co" })).status === 502);
  r = await call("/q", { method: "POST", body: '{"sql":"1 union select 2"}', headers: { "content-type": "application/json" }, ip: "7.7.7.7" });
  ok("cuerpo sospechoso: se anota si así se pide, y de fábrica se rechaza sin bloquear", r.status === 200 && (await call("/q", { host: "who.co", method: "POST", body: '{"sql":"1 union select 2"}', headers: { "content-type": "application/json" }, ip: "7.7.7.8" })).status === 403 && (await call("/", { host: "who.co", ip: "7.7.7.8" })).status === 200);
  ok("ataque rechazado", (await call("/.env", { ip: "6.6.6.6" })).status === 403);
  ok("y su IP bloqueada", (await call("/", { ip: "6.6.6.6" })).status === 403);
  // con cuántas respuestas de error se bloquea: solo cuentan los intentos distintos
  const errors = async (code, n, ip, same) => {
    for (let i = 0; i < n; i++) await call(`/e${code}`, { method: "POST", ip, body: JSON.stringify({ n: same ? 0 : i }), headers: { "content-type": "application/json" } });
    return (await call("/", { ip })).status;
  };
  for (const [code, most] of [[401, 20], [403, 50], [500, 30]]) {
    ok(`${most - 1} respuestas ${code} pasan`, (await errors(code, most - 1, `41.1.1.${code - 390 & 255}`)) === 200);
    ok(`${most} respuestas ${code} bloquean`, (await errors(code, most, `41.1.2.${code - 390 & 255}`)) === 403);
  }
  ok("la misma solicitud 100 veces con 401 no bloquea", (await errors(401, 100, "41.1.3.1", true)) === 200);
  const check = (uri, ip) => call("/", { port: 5602, ip, headers: { "x-original-uri": uri, "x-original-method": "GET" } }).then((x) => x.status);
  ok("consulta de nginx", (await check("/", "5.5.5.5")) === 204 && (await check("/", "6.6.6.6")) === 403 && (await check("/.git/config", "5.5.5.5")) === 403);

  const as = (token, { ip = "31.1.1.1", path = "/x", headers } = {}) => call(path, { host: "who.co", ip, headers: headers ?? { authorization: `Bearer ${token}` } });
  ok("sin token no pregunta", (await as("", { headers: {} })).status === 200 && !asked.length);
  const many = await Promise.all(Array.from({ length: 10 }, () => as("ana")));
  ok("10 a la vez, una sola pregunta", many.every((x) => x.status === 200) && asked.length === 1, String(asked.length));
  const secret = readFileSync(join(dir, "data/identity/who.key"), "utf8").trim();
  ok("pregunta con token, IP y secreto", asked[0].token === "ana" && asked[0].ip === "31.1.1.1" && asked[0].secret === secret && secret.length === 64 && asked[0].host === "who.co" && asked[0].vpn === false, JSON.stringify(asked[0]));
  await as("ana", { ip: "31.1.1.2" });
  ok("otra IP se pregunta aparte", asked.length === 2);
  ok("token en una cookie", (await as("", { headers: { cookie: "a=1; sid=mora" } })).status === 403);
  ok("cuenta que la app no deja entrar", (await as("mora", { ip: "31.1.1.3" })).status === 403 && (await as("ana", { ip: "31.1.1.3" })).status === 200);
  const top = [];
  for (let i = 0; i < 4; i++) top.push((await as("tope", { ip: `31.2.1.${i}` })).status);
  ok("límite de la cuenta, sumando sus IP", top.join() === "200,200,200,429", top.join());
  const before0 = asked.length;
  ok("token inválido sigue a la app, y se pregunta una vez", (await as("nadie")).status === 200 && (await as("nadie")).status === 200 && asked.length === before0 + 1);
  const outside = await Promise.all(["/interna/quien", "/INTERNA//quien/", "/interna/%71uien?x=1"].map((path) => as("ana", { path }).then((x) => x.status)));
  ok("la ruta no existe desde afuera", outside.join() === "404,404,404" && asked.length === before0 + 1, outside.join());
  const slow = Date.now();
  ok("si se demora, pasa sin saber", (await as("lento")).status === 200 && Date.now() - slow < 900);
  ok("la que va a vencer", (await as("vieja")).status === 403);
  const before1 = asked.length;
  await call("/.env", { host: "who.co", ip: "31.9.9.9", headers: {} });
  await as("ana", { ip: "31.9.9.9" });
  ok("de una IP bloqueada no se pregunta", asked.length === before1);
  identityDown = true;
  for (let i = 0; i < 6; i++) await as(`t${i}`);
  ok("con la ruta caída todo pasa y deja de insistir", asked.length === before1 + 3 && (await as("t9")).status === 200, String(asked.length - before1));
  await new Promise((r) => setTimeout(r, 1100));
  ok("vencida y sin poder preguntar, vale lo último", (await as("vieja")).status === 403 && asked.length === before1 + 3);
  identityDown = false;

  // el panel no tiene puerto: solo entra el mismo usuario de esta máquina, y de ahí lo lleva `waf connect` (test/cloud.mjs)
  const socketPath = join(dir, "data/panel.sock"), token = "";
  const api = (action, data) => call(`/${action}`, { socketPath, method: "POST", body: JSON.stringify({ app: "a", ...data }), headers: { "x-client": "8.8.8.8" } });
  ok("el panel solo para su usuario", (statSync(socketPath).mode & 0o777) === 0o600);
  {
    ok("ve los ataques", (await api("events", {}, token)).json().events.length === 6);
    const mineOf = async (action, data) => (await api(action, { app: "who", ...data }, token)).json();
    const live0 = (await mineOf("stream", { after: 0, find: { customer: "c1" } })).requests;
    ok("Stream dice de quién es", live0.length > 10 && live0.every((x) => x.who.customerName === "Tienda Uno"), JSON.stringify(live0[0]));
    const kept = (await mineOf("events", { kind: "identity" })).events;
    ok("Ataques también, y se busca por cliente", kept.some((x) => x.sample === "Suspendida" && x.who.customerId === "c2") && (await mineOf("events", { q: "c3" })).events.length === 1, JSON.stringify(kept));
    ok("el panel avisa que la ruta falla", (await mineOf("apps", {})).apps.find((x) => x.id === "who").identity.failing === true);
    ok("la regla Cuentas solo donde hay", (await mineOf("rules", {})).rules.some((x) => x.id === "identity") && !(await api("rules", {}, token)).json().rules.some((x) => x.id === "identity"));
    ok("la ficha de un usuario: IP, rutas y cliente", await (async () => {
      const a = await mineOf("account", { by: "user", id: "1" });
      return a.who.userName === "Ana" && a.ips.length >= 3 && a.ips[0].nets && a.routes.some((x) => x.name === "GET /x") && a.customers[0].id === "c1" && a.requests > 10;
    })());
    const rows = await mineOf("accounts", { by: "customer", q: "tienda" });
    ok("lista de cuentas con búsqueda", rows.total === 1 && rows.accounts[0].id === "c1" && rows.accounts[0].users === 1, JSON.stringify(rows));
    ok("Stream de un usuario", (await mineOf("stream", { after: 0, find: { user: "3" } })).requests.length === 4);
    const ids = async () => (await mineOf("rules", {})).rules.filter((x) => x.kind === "identity").map((x) => x.id);
    ok("sin riesgo en las respuestas no hay regla de riesgo", !(await ids()).includes("account-risk") && (await ids()).includes("account-ips"), String(await ids()));
    await api("set-custom", { app: "who", name: "Pro", code: "if (request.user?.extra.plan === 'pro' && request.session === 'valid') return block(request.user.customerId)", conditions: null, mode: "block" }, token);
    // espera a que vuelva a preguntar tras las fallas
    await new Promise((r) => setTimeout(r, 10500));
    ok("reglas propias con la cuenta", (await as("ana", { ip: "31.1.1.7" })).status === 403 && (await as("nadie", { ip: "31.1.1.7" })).status === 200);
    const set = (id, mode) => api("set-rule", { app: "who", id, mode }, token);
    ok("riesgo alto: primero solo registra", (await as("rica", { ip: "31.3.1.1" })).status === 200 && (await ids()).includes("account-risk") && (await mineOf("events", { q: "rica" })).events[0].rule === "account-risk");
    ok("los datos que manda la app quedan para las condiciones", (await mineOf("rules", {})).fields.includes("extra.plan") && (await mineOf("rules", {})).fields.includes("staff"));
    await set("account-risk", "deny");
    ok("y rechaza si se pide", (await as("rica", { ip: "31.3.1.1" })).status === 403);
    await set("account-risk", "off");
    await set("account-ips", "deny");
    const from = [];
    for (let i = 1; i <= 11; i++) from.push((await as("viajera", { ip: `31.4.1.${i}` })).status);
    ok("un usuario desde muchas IP", from.slice(0, 10).every((x) => x === 200) && from[10] === 403, from.join());
    await set("account-ips", "off");
    const shut = (by, id, ips) => api("block-account", { app: "who", by, id, name: "Rica", minutes: 60, ips }, token).then((x) => x.status);
    ok("solo donde hay cuentas", (await api("block-account", { by: "user", id: "5", minutes: 60, ips: true }, token)).status === 400);
    const anon = (ip) => as("", { ip, headers: {} }).then((x) => x.status);
    await shut("user", "5", false);
    ok("cuenta bloqueada: no entra por ninguna IP, y la IP sí", (await as("rica", { ip: "31.3.1.2" })).status === 403 && (await as("rica", { ip: "31.3.1.3" })).status === 403 && (await anon("31.3.1.2")) === 200);
    await shut("customer", "c5", true);
    ok("por cliente y con sus IP: cae cada una donde aparezca", (await as("rica", { ip: "31.3.1.4" })).status === 403 && (await anon("31.3.1.4")) === 403 && (await anon("31.3.1.5")) === 200);
    ok("esa IP sigue entrando a los demás proyectos", (await call("/", { ip: "31.3.1.4" })).status === 200);
    ok("la ficha muestra los dos bloqueos", (await mineOf("account", { by: "user", id: "5" })).blocks.length === 2 && (await mineOf("accounts", { by: "customer" })).accounts[0].blocked);
    await api("unblock-account", { app: "who", by: "customer", id: "c5" }, token);
    ok("dejarla entrar levanta sus IP, no el otro bloqueo", (await anon("31.3.1.4")) === 200 && (await as("rica", { ip: "31.3.1.4" })).status === 403);
    await api("unblock-account", { app: "who", by: "user", id: "5", reason: " false-positive\n" }, token);
    await api("unblock-account", { app: "who", by: "user", id: "5", reason: "otra vez" }, token);
    {
      const told = (await mineOf("audit", {})).entries.filter((x) => x.action === "unblock-account" && x.changes.some((c) => c.field === "reason"));
      ok("por qué se desbloqueó queda en Auditoría, una sola vez", told.length === 1 && told[0].changes.find((c) => c.field === "reason").to === "false-positive" && (await mineOf("blocks", {})).reasons === true, told);
    }
    ok("y al quitar los dos, entra", (await as("rica", { ip: "31.3.1.4" })).status === 200);
    const send = (token, ip, path = "/pagar", method = "POST") => call(path, { host: "who.co", ip, method, headers: { authorization: `Bearer ${token}` } }).then((x) => x.status);
    const burst = () => Promise.all([1, 2, 3, 4, 5].map((i) => send("ana", `31.6.1.${i}`)));
    // la identidad ya en memoria: que lleguen de verdad a la vez
    const warm = () => Promise.all([1, 2, 3, 4, 5].map((i) => as("ana", { ip: `31.6.1.${i}` })));
    await api("remove-custom", { app: "who", id: (await mineOf("rules", {})).custom[0].id }, token);
    const one = { limit: null, access: "all", off: false, groups: [], mode: null, body: null, skip: [], single: true };
    const allPass = async (name) => (await warm(), (most = 0), ok(name, (await burst()).every((x) => x === 200) && most > 1, String(most)));
    ok("a la vez: viene apagada", (await mineOf("rules", {})).rules.find((x) => x.id === "account-race").mode === "off");
    await api("set-route", { app: "who", route: "POST /pagar", settings: one }, token);
    await allPass("a la vez: apagada no hace nada, ni en la ruta elegida");
    await set("account-race", "monitor");
    await allPass("en solo registrar pasa");
    ok("y queda en Ataques", (await mineOf("events", { q: "ana" })).events.some((x) => x.rule === "account-race"));
    await set("account-race", "deny");
    await warm();
    most = 0;
    const raced = await burst();
    ok("a la vez: entra una sola, desde cualquier IP", most === 1 && raced.filter((x) => x === 200).length === 1 && raced.filter((x) => x === 429).length === 4, `${most} ${raced}`);
    ok("apenas termina, entra la siguiente", (await send("ana", "31.6.1.2")) === 200 && (await send("ana", "31.6.1.3")) === 200);
    ok("otra persona, otra ruta y leer no esperan", (await Promise.all([send("ana", "31.6.1.1"), send("viajera", "31.6.1.1"), send("ana", "31.6.1.1", "/pagar/otro"), send("ana", "31.6.1.2", "/pagar/otro"), send("ana", "31.6.1.1", "/pagar", "GET"), send("ana", "31.6.1.2", "/pagar", "GET")])).every((x) => x === 200));
    await new Promise((done) => {
      const req = http.request({ port: 5600, host: "127.0.0.1", path: "/pagar", method: "POST", headers: { host: "who.co", "x-real-ip": "31.6.1.1", authorization: "Bearer ana" } });
      req.on("error", done).end();
      setTimeout(() => req.destroy(new Error("corta")), 100);
    });
    ok("cortar antes de la respuesta no suelta el turno", (await send("ana", "31.6.1.2")) === 429);
    // un solo turno para todo el cliente, en todas las rutas elegidas
    const turns = (set) => api("set-turns", { app: "who", by: "customer", shared: true, linger: 0, ...set }, token).then((x) => x.status);
    const route = (path, set) => api("set-route", { app: "who", route: `POST ${path}`, settings: set && { ...one, ...set } }, token);
    ok("turnos: lo que no sirve se rechaza", (await turns({ linger: 60 })) === 400 && (await turns({ by: "otro" })) === 400 && (await api("set-turns", { app: "no", by: "user" }, token)).status === 400);
    ok("turnos: por cliente y para todas", (await turns({})) === 200 && JSON.stringify((await mineOf("rules", {})).turns) === '{"by":"customer","linger":0,"shared":true}');
    await Promise.all([route("/pagar/a", {}), route("/pagar/b", { parallel: true }), route("/e503", {})]);
    const now = (list) => Promise.all(list.map(([who, ip, path]) => send(who, ip, path)));
    await Promise.all(["ana", "caro", "robot", "viajera"].map((who) => as(who, { ip: "31.6.3.1" })));
    const mixed = await now([["ana", "31.6.3.1", "/pagar/a"], ["caro", "31.6.3.2", "/pagar/b"], ["caro", "31.6.3.3", "/pagar/a"], ["viajera", "31.6.3.1", "/pagar/a"]]);
    ok("turnos: una sola del cliente, sea quien sea y donde sea", mixed.slice(0, 3).filter((x) => x === 200).length === 1 && mixed[3] === 200, String(mixed));
    ok("turnos: Ataques dice cuál lo tenía", (await mineOf("events", { q: "caro" })).events.concat((await mineOf("events", {})).events).some((x) => x.rule === "account-race" && /^POST \/pagar\/[ab] · 0 s · 31\.6\.3\.\d$/.test(x.sample)));
    await turns({ linger: 1 });
    ok("turnos: sigue ocupado un rato después de responder", (await send("ana", "31.6.3.1", "/pagar/a")) === 200 && (await send("caro", "31.6.3.2", "/pagar/b")) === 429);
    await new Promise((r) => setTimeout(r, 1050));
    ok("turnos: y se libera", (await send("caro", "31.6.3.2", "/pagar/b")) === 200);
    await new Promise((r) => setTimeout(r, 1050));
    ok("turnos: con 503 se libera de una", (await send("ana", "31.6.3.1", "/e503")) === 503 && (await send("ana", "31.6.3.1", "/pagar/a")) === 200);
    const robots = await now([["robot", "31.6.3.1", "/pagar/b"], ["robot", "31.6.3.2", "/pagar/b"], ["robot", "31.6.3.3", "/pagar/b"]]);
    ok("turnos: una integración manda varias donde se puede", robots.every((x) => x === 200), String(robots));
    const strict = await now([["robot", "31.6.3.1", "/pagar/a"], ["robot", "31.6.3.2", "/pagar/a"]]);
    ok("turnos: donde no, de a una y sin la espera de después", String(strict.sort()) === "200,429" && (await send("robot", "31.6.3.2", "/pagar/a")) === 200, String(strict));
    await api("trust-account", { app: "who", by: "customer", id: "c1", note: "" }, token);
    await new Promise((r) => setTimeout(r, 1050));
    ok("turnos: la confianza también espera", String((await now([["ana", "31.6.3.1", "/pagar/a"], ["caro", "31.6.3.2", "/pagar/a"]])).sort()) === "200,429");
    await api("distrust-account", { app: "who", by: "customer", id: "c1" }, token);
    await turns({ by: "user", shared: false });
    await Promise.all(["/pagar/a", "/pagar/b", "/e503"].map((path) => route(path, null)));
    await api("set-route", { app: "who", route: "POST /pagar", settings: null }, token);
    // por quién se cuenta el exceso: la misma ruta con un máximo de 2, cada vez con IP nuevas
    const project = async () => (await mineOf("apps", {})).apps.find((x) => x.id === "who");
    const by = (flood_by) => api("set-app", { app: "who", id: "who", flood_by }, token).then((x) => x.status);
    const spend = async (list, path) => {
      await route(path, { limit: 2, single: false });
      const got = [];
      for (const [who, ip] of list) got.push(await send(who, ip, path));
      return got.join();
    };
    ok("exceso: viene por IP", (await project()).flood_by === "ip" && (await by("pais")) === 400);
    ok("exceso por IP: la comparten", (await spend([["ana", "31.6.5.1"], ["aparte", "31.6.5.1"], ["caro", "31.6.5.1"], ["ana", "31.6.5.2"]], "/tope/ip")) === "200,200,429,200");
    ok("exceso: se cambia por usuario", (await by("user")) === 200 && (await project()).flood_by === "user");
    ok("exceso por usuario: ni comparte ni se salva cambiando de IP", (await spend([["ana", "31.6.5.1"], ["ana", "31.6.5.2"], ["caro", "31.6.5.1"], ["aparte", "31.6.5.1"], ["ana", "31.6.5.3"], ["caro", "31.6.5.1"]], "/tope/usuario")) === "200,200,200,200,429,200");
    await by("customer");
    ok("exceso por cliente: suma a toda su gente", (await spend([["ana", "31.6.5.1"], ["caro", "31.6.5.2"], ["aparte", "31.6.5.1"], ["caro", "31.6.5.3"]], "/tope/cliente")) === "200,200,200,429");
    ok("exceso: sin sesión, por IP", (await spend([["nadie", "31.6.5.7"], ["nadie", "31.6.5.7"], ["nadie", "31.6.5.7"], ["nadie", "31.6.5.8"]], "/tope/nadie")) === "200,200,429,200");
    await by("ip");
    await Promise.all(["ip", "usuario", "cliente", "nadie"].map((x) => route(`/tope/${x}`, null)));
    ok("sin rutas elegidas no vale en ninguna", (await Promise.all([1, 2, 3].map((i) => send("viajera", `31.6.2.${i}`)))).every((x) => x === 200));
    await set("account-race", "off");

    // cuánto dura un bloqueo, según lo grave
    const bans = (set, app = "who") => api("set-bans", { app, ...set }, token).then((x) => x.status);
    const rule = async (id) => (await mineOf("rules", {})).rules.find((x) => x.id === id);
    const lasted = async (ip, path) => {
      await call(path, { host: "who.co", ip });
      const b = (await mineOf("blocks", {})).blocks.find((x) => x.ip === ip);
      await api("unblock", { app: "who", ip }, token);
      return b && (b.until ? Math.round((b.until - b.at) / 60_000) : "siempre");
    };
    const standard = { low: 1440, medium: 10_080, high: 43_200, critical: 0 };
    ok("bloqueos: vienen como siempre", Object.entries((await mineOf("rules", {})).bans).every(([k, v]) => standard[k] === v) && (await lasted("31.7.1.1", "/.env")) === 10_080 && (await rule("flood")).severity === "low");
    ok("bloqueos: lo que no sirve se rechaza", (await bans({ low: 5 })) === 400 && (await bans({ low: 600_000 })) === 400 && (await bans({ low: "x" })) === 400 && (await bans({ low: 60 }, "no")) !== 200);
    ok("bloqueos: y no cambia nada", (await bans({ medium: 60, high: 5 })) === 400 && (await mineOf("rules", {})).bans.medium === 10_080);
    ok("bloqueos: una hora los de nivel medio, lo demás igual", (await bans({ medium: 60 })) === 200 && (await lasted("31.7.1.2", "/.env")) === 60 && (await mineOf("rules", {})).bans.high === 43_200);
    ok("bloqueos: o definitivo", (await bans({ medium: 0 })) === 200 && (await lasted("31.7.1.3", "/.env")) === "siempre");
    ok("bloqueos: queda en la auditoría", (await mineOf("audit", {})).entries.some((x) => x.action === "set-bans" && x.changes.some((c) => c.field === "medium" && c.to === 0)));
    await bans(standard);

    ok("para bloquear con su cuenta: entra", (await as("rica", { ip: "31.3.2.1" })).status === 200 && (await as("rica", { ip: "31.3.2.2" })).status === 200);
    await call("/.env", { host: "who.co", ip: "31.3.2.1" });
    ok("bloquear la IP deja por fuera a sus usuarios, desde cualquier otra", (await as("rica", { ip: "31.3.2.2" })).status === 403 && (await anon("31.3.2.2")) === 200);
    ok("la ficha dice por cuál IP", (await mineOf("account", { by: "user", id: "5" })).blocks[0].nets.join() === "31.3.2.1/32");
    await api("unblock", { app: "who", ip: "31.3.2.1" }, token);
    ok("y al quitar el bloqueo, entran", (await as("rica", { ip: "31.3.2.2" })).status === 200);

    const trust = (action, by, id) => api(action, { app: "who", by, id, name: "Rica" }, token).then((x) => x.status);
    const inject = (tok, ip, method = "GET") => call("/x?q=1%20union%20select%202", { host: "who.co", ip, method, headers: { authorization: `Bearer ${tok}` } }).then((x) => x.status);
    const amount = (id, n) => api("set-amount", { app: "who", id, amount: n }, token).then((x) => x.status);
    ok("número por fuera de lo posible, o de una regla que no cuenta", (await amount("account-ips", 0)) === 400 && (await amount("account-risk", 5)) === 400);
    const rowOf = async (id) => (await mineOf("rules", {})).rules.find((x) => x.id === id);
    ok("una regla que cuenta trae su número normal", (await rowOf("account-ips")).amount.value === 10);
    await amount("account-ips", 2);
    await set("account-ips", "deny");
    const seen3 = [];
    for (const i of [1, 2, 3]) seen3.push((await call("/x", { host: "who.co", ip: `31.6.9.${i}`, headers: { authorization: "Bearer viajera" } })).status);
    ok("cambiar el número cambia cuándo actúa", seen3.at(-1) === 403 && (await rowOf("account-ips")).amount.value === 2, seen3.join());
    const hits = (await mineOf("events", { rule: "account-ips" })).events;
    ok("Ataques de una sola regla", hits.length > 0 && hits.every((x) => x.rule === "account-ips"));
    ok("la misma cuenta desde varias IP es un solo registro", hits.filter((x) => x.who.userId === hits[0].who.userId).length === 1, String(hits.length));
    await set("account-ips", "off");
    await amount("account-ips", null);
    ok("sin número vuelve al normal", (await rowOf("account-ips")).amount.value === 10);

    // la red neuronal: aprendió al arrancar de la historia que se le dejó
    const mind = () => mineOf("behavior", {});
    for (let i = 0; i < 100 && !(await mind()).learned; i++) await new Promise((r) => setTimeout(r, 100));
    ok("red neuronal: aprende sola al arrancar", (await mind()).learned?.hours === 360 && (await mind()).days === 4, JSON.stringify((await mind()).learned));
    ok("empieza solo registrando, y no acepta bloquear", (await rowOf("behavior")).mode === "monitor" && (await api("set-rule", { app: "who", id: "behavior", mode: "block" }, token)).status === 400);
    await set("behavior", "deny");
    const walk = async (tok, ip, n) => { const out = []; for (let i = 0; i < n; i++) out.push((await as(tok, { ip, path: `/facturas/${i}` })).status); return out; };
    const walked = await walk("viajera", "31.8.1.1", 200);
    ok("recorrer datos en orden: empieza pasando y termina rechazado", walked[0] === 200 && walked.at(-1) === 429, walked.join());
    const [moved, other] = [(await as("viajera", { ip: "31.8.1.2" })).status, (await as("nueva", { ip: "31.8.1.1" })).status];
    ok("cambiar de IP no lo salva, y otra cuenta sigue", moved === 429 && other === 200, `${moved}, ${other}`);
    const strange = (await mind()).odd[0];
    ok("dice quién y por qué", strange.score >= 97 && strange.who?.userId && strange.why.some((x) => x.about === "datos en orden"), JSON.stringify(strange));
    const told = (await mineOf("events", { rule: "behavior" })).events[0];
    ok("queda en Ataques sin bloquear la IP", told?.action === "denied" && told.sample.startsWith("Rareza ") && (await anon("31.8.1.1")) === 200, JSON.stringify(told));
    const usual = (on) => api("set-normal", { app: "who", id: strange.id, on }, token).then((x) => x.status);
    ok("«Es normal»: deja de señalarla, y se puede quitar", (await usual(true)) === 200 && (await as("viajera", { ip: "31.8.1.2" })).status === 200 && (await usual(false)) === 200 && (await as("viajera", { ip: "31.8.1.2" })).status === 429);
    ok("lo que puede gastar se escoge, con topes", (await amount("behavior-cpu", 5)) === 200 && (await amount("behavior-ram", 16)) === 200 && (await amount("behavior-ram", 4)) === 400 && (await amount("behavior-cpu", 101)) === 400 && (await mind()).cpu === 5 && (await mind()).ram === 16);
    // las 30 cuentas de la historia se parecen: un solo grupo
    const crowds = (extra = {}) => mineOf("crowds", extra);
    const { crowds: made } = await crowds();
    const inside = await crowds({ id: made[0].id });
    ok("grupos: los hace sola y dice quién está adentro", made.length >= 1 && made.reduce((n, c) => n + c.count, 0) === 30 && inside.total === made[0].count && inside.members[0].id.startsWith("user h"), JSON.stringify(made));
    const move = (ids, to) => api("move-crowd", { app: "who", ids, to }, token).then((x) => x.status);
    const someone = inside.members[0].id;
    ok("sacar a alguien de su grupo vale ya", (await move([someone], "")) === 200 && (await crowds({ id: made[0].id })).total === inside.total - 1 && (await crowds({ id: "", q: someone.slice(5) })).members.some((m) => m.id === someone && m.hand));
    ok("y volver a meterlo", (await move([someone], made[0].id)) === 200 && (await crowds({ id: made[0].id })).members.some((m) => m.id === someone && m.hand));
    ok("un grupo que no existe o alguien que no es nadie", (await move([someone], "g99")) === 404 && (await move(["x"], "")) === 400 && (await move([], "")) === 400);
    await api("set-crowd", { app: "who", id: made[0].id, name: " Operadores " }, token);
    ok("cambiarle el nombre", (await crowds()).crowds[0].name === "Operadores" && (await api("set-crowd", { app: "who", id: "g99", name: "x" }, token)).status === 404);
    const learnedAt = (await mind()).learned.at;
    for (let i = 0; i < 700 && (await mind()).learned.at === learnedAt; i++) await new Promise((r) => setTimeout(r, 100));
    ok("al volver a aprender respeta el nombre y lo movido", (await mind()).learned.at > learnedAt && (await crowds()).crowds[0].name === "Operadores" && (await crowds({ id: made[0].id })).members.some((m) => m.id === someone && m.hand));
    ok("marcar algo que no es una cuenta ni una IP", (await api("set-normal", { app: "who", id: "x", on: true }, token)).status === 400);
    await set("behavior", "off");
    ok("apagada no hace nada", (await as("viajera", { ip: "31.8.1.2" })).status === 200);

    await trust("trust-account", "customer", "c5");
    ok("cliente de confianza: no se revisa, los demás sí", (await inject("rica", "31.7.1.1")) === 200 && (await inject("viajera", "31.7.1.2")) === 403);
    ok("entra aunque su IP esté bloqueada; sin su sesión no", (await call("/.env", { host: "who.co", ip: "31.7.1.3" })).status === 403 && (await as("rica", { ip: "31.7.1.3" })).status === 200 && (await as("viajera", { ip: "31.7.1.3" })).status === 403);
    await api("set-route", { app: "who", route: "* /cerrada", settings: { ...one, single: false, access: "trusted" } }, token);
    ok("no abre una ruta que es solo de grupos", (await as("rica", { ip: "31.7.1.1", path: "/cerrada" })).status === 403);
    ok("sale en Confianza y en su ficha", (await mineOf("trusted", {})).accounts[0].id === "c5" && (await mineOf("account", { by: "user", id: "5" })).trusts.length === 1);
    await shut("user", "5", false);
    ok("un usuario bloqueado de un cliente de confianza no entra", (await as("rica", { ip: "31.7.1.1" })).status === 403);
    await trust("trust-account", "user", "5");
    ok("confiar en él lo deja entrar", (await as("rica", { ip: "31.7.1.1" })).status === 200);
    await trust("distrust-account", "user", "5");
    await trust("distrust-account", "customer", "c5");
    ok("y sin confianza se revisa otra vez", (await inject("rica", "31.7.1.4")) === 403);

    const strictAll = async (m) => { for (const x of (await mineOf("rules", {})).rules.filter((x) => x.strict)) await set(x.id, m); };
    const ask = (path, ip) => call(path, { host: "who.co", ip }).then((x) => x.status);
    ok("nivel exigente: viene apagado", (await ask("/private.key", "31.9.1.1")) === 200);
    ok("avisa que la app sí usa esa ruta", (await mineOf("rules", {})).rules.find((x) => x.id === "strict-files").uses.includes("/private.key"));
    await strictAll("block");
    ok("exigente: rechaza sin bloquear a la primera", (await ask("/server.log", "31.9.1.2")) === 403 && (await ask("/x", "31.9.1.2")) === 200 && (await ask("/.well-known/x", "31.9.1.2")) === 200);
    await amount("strikes", 1);
    ok("con 1 ataque bloquea la IP", (await ask("/solr/", "31.9.1.3")) === 403 && (await ask("/x", "31.9.1.3")) === 403);
    await amount("strikes", null);
    const sendForm = (ip) => call("/chat", { method: "POST", host: "who.co", ip, headers: { "content-type": "multipart/form-data; boundary=b" }, body: '--b\r\nContent-Disposition: form-data; name="q"\r\n\r\n\' HAVING 1=1\r\n--b--\r\n' }).then((x) => x.status);
    const bodyMode = (body) => api("set-app", { id: "who", body }, token).then((x) => x.status);
    ok("los datos enviados: se rechazan sin bloquear la IP", (await bodyMode("block")) === 200 && (await sendForm("31.9.1.6")) === 403 && (await ask("/x", "31.9.1.6")) === 200);
    ok("con 1 en los datos bloquea la IP a la primera", (await amount("strikes-body", 1)) === 200 && (await sendForm("31.9.1.7")) === 403 && (await ask("/x", "31.9.1.7")) === 403);
    ok("un dato normal no", (await call("/chat", { method: "POST", host: "who.co", ip: "31.9.1.8", headers: { "content-type": "application/json" }, body: '{"q":"having 2 cats"}' })).status === 200 && (await ask("/x", "31.9.1.8")) === 200);
    await amount("strikes-body", null);
    await bodyMode("monitor");
    await strictAll("off");
    const traps = (list) => api("set-traps", { app: "who", traps: list }, token).then((x) => x.status);
    ok("trampa mal escrita, o que la app usa", (await traps(["admin"])) === 400 && (await traps(["/*"])) === 400 && (await traps(["/private.key"])) === 409);
    await traps(["/api/admin/export", "/Viejo/*", ""]);
    ok("trampa: queda bloqueado a la primera", (await ask("/viejo/a", "31.9.1.4")) === 403 && (await ask("/x", "31.9.1.4")) === 403 && (await ask("/viejos", "31.9.1.5")) === 200);
    await traps([]);

    ok("avisos apagados: no hay nada", !existsSync(join(dir, "data/outbox")) && !(await mineOf("alerts", {})).on);
    await api("set-alerts", { on: true, all: false, off: ["down"] });
    await call("/.env", { host: "who.co", ip: "31.8.1.1" });
    await inject("nadie", "31.8.1.2");
    await inject("nadie", "31.8.1.3");
    await new Promise((r) => setTimeout(r, 5500));
    const waiting = readdirSync(join(dir, "data/outbox"));
    const said = readFileSync(join(dir, "data/outbox", waiting[0]), "utf8"), { lines, more } = JSON.parse(said);
    ok("avisa del ataque, no del escaneo, con el detalle y sin lo que mandaron", waiting.length === 1 && lines.length === 1 && lines[0].app === "who" && lines[0].count === 2 && more === 0 && lines[0].hits.length === 2 && lines[0].hits[0].ip === "31.8.1.2" && lines[0].hits[0].path.startsWith("/") && lines[0].action !== undefined && !/31\.8\.1\.1"|union[^-]|nadie/.test(said), said);
    await api("set-alerts", { on: false, all: false, off: [] });

    await set("account-tokens", "block");
    // la app rechaza unos con 401 y otros con 403: así no llega al tope de errores de ninguno
    const guess = [], tries = (i, ip, headers) => as(`x${i}`, { ip, path: i % 2 ? "/e401" : "/e403", headers }).then((x) => x.status);
    for (let i = 0; i < 21; i++) guess.push(await tries(i, "31.5.1.1"));
    ok("probar tokens la deja por fuera", guess.slice(0, 20).every((x, i) => x === (i % 2 ? 401 : 403)) && (await as("nadie", { ip: "31.5.1.1" })).status === 403, guess.join());
    ok("repetir uno vencido no", (await Promise.all(Array.from({ length: 30 }, () => as("nadie", { ip: "31.5.1.2" })))).every((x) => x.status === 200));
    const out = async (ip) => (await as("nadie", { ip })).status;
    for (let i = 0; i < 40; i++) await as("", { ip: "31.5.1.3", path: i % 2 ? "/e401" : "/e403", headers: { cookie: `sid=nueva${i}` } });
    ok("ni una cookie que cambia en cada respuesta", (await out("31.5.1.3")) === 200);
    for (let i = 0; i < 40; i++) await as(`webhook${i}`, { ip: "31.5.1.4" });
    ok("ni un token distinto cada vez que la app acepta", (await out("31.5.1.4")) === 200);
    const events = async (find) => (await api("events", find, token)).json().events;
    const cases = (data) => api("set-case", { app: "who", ...data }, token).then((x) => x.status);
    const mineNow = async () => (await mineOf("events", {})).events;
    const [first, ...rest] = await mineNow(), twin = rest.find((x) => x.ip === first.ip);
    ok("caso: nota y cerrado", (await cases({ id: first.id, note: " revisado\nya ", by: "otro" })) === 200 && (await cases({ id: first.id, closed: true })) === 200 && (await mineNow())[0].case?.note === "revisado\nya" && (await mineNow())[0].case.closed && (await mineNow())[0].case.by !== "otro", JSON.stringify((await mineNow())[0].case));
    ok("solo ese", (await mineNow()).filter((x) => x.case?.closed).length === 1);
    await cases({ id: first.id, closed: true, same: true });
    ok("todos los de su IP, y los demás no", (await mineNow()).every((x) => !!x.case?.closed === (x.ip === first.ip)), String(!!twin));
    await cases({ id: first.id, closed: false, same: true });
    await cases({ id: first.id, note: "" });
    ok("abierto y sin nota no queda nada", (await mineNow()).every((x) => !x.case));
    ok("caso de otro proyecto o que no existe", (await cases({ id: 999999, closed: true })) === 404 && (await api("set-case", { app: "a", id: first.id, closed: true }, token)).status === 404);
    ok("el caso queda en Auditoría", (await mineOf("audit", {})).entries.some((x) => x.action === "set-case" && x.target.startsWith(first.ip)));
    ok("filtros de Ataques", (await events({ action: "monitored" })).length === 1 && (await events({ kind: "probe", hours: 1 })).length === 2 && (await events({ net: "tor" })).length === 0 && (await events({ cc: "CO" })).length === 0);
    const drawn = (await api("events", { kind: "sqli", hours: 24 }, token)).json();
    const sum = (list) => list.reduce((a, b) => a + b, 0);
    ok("la gráfica cuenta lo mismo que la lista", drawn.trend.now.length === 24 && sum(drawn.trend.now) === drawn.events.length && drawn.events.length > 0);
    ok("con los tipos que quedaron por fuera del filtro", drawn.trend.kinds.some((k) => k.name !== "sqli" && k.count > 0) && drawn.trend.kinds.find((k) => k.name === "sqli").count === drawn.events.length);
    ok("recién instalado no hay con qué comparar", drawn.trend.before === null && drawn.trend.kinds.every((k) => k.before === null));
    ok("al pasar de página no se repite la gráfica", (await api("events", { before: drawn.events[0].id }, token)).json().trend === null);
    const { kind, action } = (await api("events", { kind: "sqli" }, token)).json().counts;
    const [every, stopped] = [await events({}), await events({ stopped: true })];
    ok("sin lo que solo se registró", stopped.length === every.length - 1 && stopped.every((e) => e.action !== "monitored"));
    ok("conteo de cada filtro", kind.find((x) => x.name === "probe")?.count === 2 && action.map((x) => `${x.name}${x.count}`).join() === "monitored1", JSON.stringify({ kind, action }));
    const newest = every[0].at;
    ok("ataques de un tramo", (await events({ from: newest, to: newest + 1 })).every((e) => e.at === newest) && (await events({ from: newest + 1 })).length === 0 && (await events({ to: newest })).every((e) => e.at < newest));
    await new Promise((r) => setTimeout(r, 5500));
    const [hit] = await events({ q: "6.6.6.6" });
    const past = (await api("activity", { ip: "6.6.6.6", at: hit.at }, token)).json().activity;
    ok("guarda lo que hizo antes del bloqueo", past?.kept === true && past.total === 1 && past.requests[0].url === "/.env" && past.requests[0].app === "a", JSON.stringify(past));
    const free = (await api("activity", { ip: "7.7.7.7", at: Date.now() }, token)).json().activity;
    ok("sin bloqueo también", free?.total === 1, JSON.stringify(free));
    await api("trust", { ip: "6.6.6.6", note: "prueba" }, token);
    ok("confiar desbloquea", (await call("/", { ip: "6.6.6.6" })).status === 200);
    await api("trust", { ip: "6.6.6.6", note: "prueba", minutes: 60 }, token);
    r = (await api("trusted", {}, token)).json();
    const brief = r.trusted.filter((t) => t.ip === "6.6.6.6");
    ok("confianza por un tiempo", r.expires === true && brief.length === 1 && brief[0].until > Date.now() && brief[0].until <= Date.now() + 3_600_000 && brief[0].used > 0, JSON.stringify(brief));
    ok("no bloquea la propia IP", (await api("block", { ip: "8.8.8.8" }, token)).status === 409);
    r = (await api("traffic", { hours: 1 }, token)).json();
    ok("cuenta respuestas", r.status[0] > 5 && r.requests > r.stopped && r.routes.some((x) => x.route === "POST /up"), JSON.stringify(r).slice(0, 300));
    r = (await api("stream", { after: 0 }, token)).json().requests;
    ok("stream con etiquetas", r.some((x) => x.tag === "attack" && x.kind === "probe") && r.some((x) => x.tag === "blocked") && r.some((x) => x.tag === "clean" && x.status === 200));
    await api("set-route", { route: "get /poca/*", settings: { limit: 2, access: "all", mode: null, body: null, skip: [] } }, token);
    const codes = [];
    for (let i = 0; i < 3; i++) codes.push((await call("/poca/x", { ip: "4.4.4.4" })).status);
    ok("límite por ruta", codes.join() === "200,200,429" && (await call("/", { ip: "4.4.4.4" })).status === 200, codes.join());
    const marked = async (route) => (await api("routes", {}, token)).json().routes.find((x) => x.route === route)?.settings ?? null;
    const plain = { skip: [], body: null, mode: null, groups: [], off: false, access: "all", limit: null };
    await api("set-route", { route: "GET /normal", settings: { ...plain, limit: 9 } }, token);
    const withLimit = await marked("GET /normal");
    await api("set-route", { route: "GET /normal", settings: plain }, token);
    ok("una ruta con todo normal no queda con ajustes", withLimit?.limit === 9 && (await marked("GET /normal")) === null);
    ok("ruta mal escrita", (await api("set-route", { route: "hola", settings: null }, token)).status === 400);
    ok("Tor no entra", (await call("/", { ip: "66.6.6.6" })).status === 403);
    const live = (await api("stream", { after: 0 }, token)).json().requests;
    ok("etiqueta de Tor", live.some((x) => x.ip === "66.6.6.6" && x.nets[0] === "tor") && live.some((x) => x.ip !== "66.6.6.6" && !x.nets.length));
    await api("set-rule", { id: "tor", mode: "off" }, token);
    ok("Tor en Bloquear: la IP queda por fuera aunque se apague la regla", (await call("/", { ip: "66.6.6.6" })).status === 403);
    ok("buscar rutas no se puede poner en Rechazar", (await api("set-rule", { id: "scan", mode: "deny" }, token)).status === 400);
    await api("unblock", { ip: "66.6.6.6" }, token);
    ok("Tor apagado sí", (await call("/", { ip: "66.6.6.6" })).status === 200);
    r = (await api("rules", {}, token)).json().rules;
    ok("límite y orígenes en reglas", r[0].limit === 1200 && r.some((x) => x.id === "tor" && x.mode === "off" && x.size === 1) && r.some((x) => x.id === "vpn" && x.mode === "monitor"));
    await api("set-app", { id: "a", flood_per_minute: 900 }, token);
    ok("cambiar solo el límite", (await api("rules", {}, token)).json().rules[0].limit === 900);
    ok("ruta con id", (await api("set-route", { route: "/cosas/12/*", settings: { limit: null, access: "all", mode: null, body: null, skip: ["vpn"] } }, token)).json().route === "* /cosas/:id/*");
    const group = (await api("set-group", { name: "Oficina", full: false, all: false, members: [{ ip: "44.1.0.0/16", note: "Sede" }] }, token)).json().id;
    ok("grupo mal escrito", (await api("set-group", { name: "X", full: false, all: false, members: [{ ip: "hola" }] }, token)).status === 400);
    const only = { limit: null, access: "trusted", groups: [group], mode: null, body: null, skip: [] };
    ok("grupo que no existe", (await api("set-route", { route: "/admin/*", settings: { ...only, groups: ["nada"] } }, token)).status === 400);
    await api("set-route", { route: "/admin/*", settings: only }, token);
    ok("solo entra el grupo", (await call("/admin/x", { ip: "44.1.2.3" })).status === 200 && (await call("/admin/x", { ip: "45.1.2.3" })).status === 403);
    ok("uso del grupo", (await api("trusted", {}, token)).json().groups[0].routes === 1);
    const whole = (settings) => api("set-route", { route: "/*", settings }, token), pub = (settings) => api("set-route", { route: "/publica/*", settings }, token);
    await pub({ ...only, access: "open", groups: [] });
    await whole(only);
    const enter = (path, ip) => call(path, { ip }).then((x) => x.status);
    ok("todo cerrado menos una carpeta", (await enter("/publica/x", "45.1.2.3")) === 200 && (await enter("/otra", "45.1.2.3")) === 403 && (await enter("/otra", "44.1.2.3")) === 200);
    ok("la abierta no deja llegar a las cerradas", (await enter("/publica/%2e%2e/otra", "45.1.2.4")) === 403 && (await enter("/publica//otra", "45.1.2.5")) === 403);
    await whole(null);
    await pub(null);
    await api("remove-group", { id: group }, token);
    ok("sin grupo, sigue cerrada", (await call("/admin/x", { ip: "44.1.2.3" })).status === 403);
    const mine = (code, extra = {}) => api("set-custom", { name: "Mía", code, conditions: null, mode: "block", ...extra }, token).then((x) => x.json());
    ok("regla mal escrita", (await mine("return (")).fault?.line === 1);
    const custom = (await mine("if (request.data?.monto > 9 && request.headers['x-canal'] === 'web') return block('monto ' + request.data.monto)")).id;
    const pay = (monto, canal = "web") => call("/pagos", { method: "POST", ip: "77.1.1.1", body: JSON.stringify({ monto }), headers: { "content-type": "application/json", "x-canal": canal } }).then((x) => x.status);
    ok("regla propia con cuerpo y encabezado", (await pay(10)) === 403 && (await pay(1)) === 200 && (await pay(10, "app")) === 200);
    ok("queda en Ataques", (await api("events", { kind: "custom" }, token)).json().events[0]?.sample === "monto 10");
    await mine("while (true) {}", { id: custom });
    const before = Date.now();
    ok("una que no termina no tumba nada", (await call("/", { ip: "77.1.1.2" })).status === 200 && Date.now() - before < 500);
    ok("y se avisa", (await api("rules", {}, token)).json().custom[0].failing.count === 1);
    const tried = (await api("try-custom", { code: "return request.path === '/pagos'" }, token)).json();
    ok("probar una regla", tried.count === 3 && tried.total > 3, JSON.stringify(tried).slice(0, 200));
    await api("remove-custom", { id: custom }, token);
    ok("sin países por defecto", (await api("rules", {}, token)).json().rules.find((x) => x.id === "country").mode === "off");
    const cc = (code, out) => api("set-country", { cc: code, out }, token);
    const chosen = async () => { const r = (await api("rules", {}, token)).json(); return `${r.countries} ${r.countries_only} ${r.rules.find((x) => x.id === "country").mode}`; };
    ok("bloquear un país desde el mapa", (await cc("CU", true)).status === 200 && (await chosen()) === "CU false deny");
    ok("el panel dice que no entra, y otro sí", (await api("country", { cc: "CU" }, token)).json().out === true && (await api("country", { cc: "CO" }, token)).json().out === false);
    await cc("CU", false);
    ok("y dejarlo entrar", (await chosen()) === " false deny");
    await api("set-app", { id: "a", countries: ["CO", "MX"], countries_only: true }, token);
    await cc("CO", true);
    ok("con «únicos que entran», bloquear lo saca de la lista", (await chosen()) === "MX true deny" && (await api("country", { cc: "CO" }, token)).json().out === true);
    ok("el último no se puede sacar: entrarían todos", (await cc("MX", true)).status === 409 && (await chosen()) === "MX true deny");
    await cc("AR", false);
    ok("dejar entrar lo suma", (await chosen()) === "AR,MX true deny");
    await api("set-rule", { id: "country", mode: "off" }, token);
    ok("con la regla apagada y lista guardada, no toca nada", (await cc("CU", true)).status === 409 && (await chosen()) === "AR,MX true off");
    await api("set-app", { id: "a", countries: [], countries_only: false }, token);
    const nord = () => call("/", { ip: "79.1.1.9" }).then((x) => x.status);
    ok("sin proveedores elegidos, pasa", (await nord()) === 200);
    ok("un proveedor que no existe no se guarda", (await api("set-network", { id: "vpn-otra", out: true }, token)).status === 400 && (await api("set-network", { id: "ASx", out: true }, token)).status === 400);
    await api("set-network", { id: "vpn-nord", out: true }, token);
    ok("VPN elegida: no entra, y las demás sí", (await nord()) === 403 && (await call("/", { ip: "79.1.2.9" })).status === 200);
    ok("queda en Ataques con su nombre", (await api("events", { kind: "network" }, token)).json().events[0]?.sample === "NordVPN");
    ok("y sale primero entre los elegidos", (await api("networks", {}, token)).json().networks[0].out === true);
    await api("set-rule", { id: "network", mode: "monitor" }, token);
    ok("solo registrar: entra", (await nord()) === 200);
    await api("set-rule", { id: "network", mode: "deny" }, token);
    await api("set-network", { id: "vpn-nord", out: false }, token);
    ok("al quitarla, entra", (await nord()) === 200);
    const robot = () => call("/", { ip: "78.1.1.1", headers: { "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/159.0.0.0 Safari/537.36" } }).then((x) => x.status);
    ok("bots: solo registra", (await robot()) === 200 && (await api("events", { kind: "bot" }, token)).json().events[0]?.rule === "bot-automated");
    await api("set-rule", { id: "bot-automated", mode: "deny" }, token);
    ok("bots: rechaza si se pide", (await robot()) === 403);
    await api("set-rule", { id: "bot-odd", mode: "block" }, token);
    const odd = await call("/", { ip: "78.1.1.2", headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36" } });
    ok("el dudoso nunca se bloquea", odd.status === 200);
    await api("set-route", { route: "* /reporte", settings: { ...only, access: "all", groups: [], off: true } }, token);
    r = await call("/reporte", { ip: "77.1.1.3", headers: { accept: "text/html" } });
    ok("ruta apagada", r.status === 503 && r.text.includes("No disponible por ahora"), r.text.slice(0, 200));
    ok("apagada en un sitio estático", (await check("/reporte", "77.1.1.3")) === 401);
    ok("las demás siguen", (await call("/reportes", { ip: "77.1.1.3" })).status === 200);
    for (let i = 0; i < 25; i++) await call(`/404?${i}`, { ip: "79.1.1.1" });
    ok("fallar en una misma ruta no frena", (await call("/", { ip: "79.1.1.1" })).status === 200);
    const found = async (find) => (await api("stream", { after: 0, find }, token)).json().requests;
    ok("filtros del Stream", (await found({ ip: "78.1.1.2" })).length === 1 && (await found({ route: "POST /pagos" })).length === 3 && (await found({ show: "errors" })).every((x) => x.status >= 400));
    r = await call("/_waf_error/404", { port: 5602, headers: { accept: "text/html" } });
    ok("página de error propia", r.status === 200 && r.text.includes("Esta página no existe"));
  }

  {
    // el honeypot: a quien queda bloqueado se le sigue la corriente, y a nadie más
    const say = async (action, data = {}) => (await api(action, data)).json();
    const fromApp = (x) => x.text.includes('"sha"');
    ok("sin prender, todo sigue igual", (await call("/.env", { ip: "81.1.1.1" })).status === 403 && !(await say("apps")).apps.find((x) => x.id === "a").honeypot);
    // los archivos de despliegue: apagada; prendida bloquea, pero solo si la app no los tiene
    const files = async () => (await say("rules")).rules.find((x) => x.id === "strict-deploy");
    ok("la de archivos de despliegue nace apagada", (await files()).mode === "off" && (await files()).strict && (await call("/falta/vercel.json", { ip: "85.1.1.1" })).status === 404);
    await api("set-rule", { id: "strict-deploy", mode: "block" });
    ok("prendida, detiene el que la app no tiene", (await call("/falta/vercel.json", { ip: "85.1.1.2" })).status === 403 && (await say("events", { q: "85.1.1.2" })).events[0]?.rule === "strict-deploy", await files());
    ok("y deja el que la app sí sirve", fromApp(await call("/vercel.json", { ip: "85.1.1.3" })) && fromApp(await call("/package.json", { ip: "85.1.1.3" })));
    ok("solo se prende o se apaga", (await api("set-rule", { id: "honeypot", mode: "monitor" })).status === 400 && (await api("set-rule", { id: "honeypot", mode: "block" })).status === 200 && (await say("apps")).apps.find((x) => x.id === "a").honeypot);
    ok("una ruta de la app no se puede poner", (await api("set-honeypot", { routes: ["/stream"] })).status === 409 && (await api("set-honeypot", { routes: ["/panel-viejo/*"] })).status === 200);
    const hints = (await say("honeypot")).suggested;
    ok("sugiere muchas, menos las que la app usa", hints.length >= 40 && !hints.includes("/panel-viejo/*") && hints.includes("/backups/*"), hints);
    await call("/backups/hoy", { ip: "81.1.2.1" });
    await call("/jenkins/x", { ip: "81.1.2.1", headers: {} });
    ok("la que contesta bien deja de sugerirse", !(await say("honeypot")).suggested.includes("/backups/*"), "");
    await api("set-honeypot", { routes: ["/panel-viejo/*", "/.env"] });
    const env = await call("/.env", { ip: "81.1.1.2" });
    ok("una ruta del honeypot que es un ataque también bloquea", (await say("blocks")).blocks.some((b) => b.ip === "81.1.1.2"));
    ok("y la contesta el honeypot", env.status === 200, env.status);
    ok("un .env falso, que no se guarda en ninguna caché", env.status === 200 && /AWS_ACCESS_KEY_ID=AKIA/.test(env.text) && env.headers["cache-control"] === "no-store" && !fromApp(env), env.text.slice(0, 200));
    const [again, others] = await Promise.all([call("/.env", { ip: "81.1.1.2" }), call("/.env", { ip: "81.1.1.3" })]);
    ok("el mismo para él, otro para los demás", again.text === env.text && others.status === 200 && others.text !== env.text);
    // la cuenta que solo resuelve una IA: los números van con letras
    const small = "zero one two three four five six seven eight nine".split(" "), tens = "- - twenty thirty forty fifty sixty seventy eighty ninety".split(" ");
    const value = (w) => w.split("-").reduce((n, x) => n + (tens.indexOf(x) > 1 ? tens.indexOf(x) * 10 : small.indexOf(x)), 0);
    const [, one, two, token] = env.text.match(/Add ([a-z-]+) and ([a-z-]+), .*?\/session\/(\w{12})\//);
    r = await call(`/session/${token}/${value(one) + value(two)}`, { ip: "81.1.1.12" });
    ok("a quien resuelve la cuenta le contesta el honeypot, aunque venga de otra IP", !fromApp(r) && r.status === 200 && !!r.json().session, r.text.slice(0, 200));
    const clever = (await say("honeypot")).visits.find((v) => v.ip === "81.1.1.2");
    ok("y queda como una posible IA, con lo que tardó", clever?.ai?.right === true && clever.ai.took < 60_000 && !("sum" in clever), clever);
    ok("una dirección parecida es de la app", fromApp(await call("/session/000000000000/5", { ip: "81.1.1.5" })));
    r = await call("/wp-admin/", { ip: "81.1.1.13" });
    ok("WordPress manda a su entrada", r.status === 302 && r.headers.location.startsWith("/wp-login.php?redirect_to="), r.headers);
    r = await call("/wp-login.php", { ip: "81.1.1.13" });
    ok("que se ve como la de verdad", r.status === 200 && r.text.includes('id="loginform"') && /^PHP/.test(r.headers["x-powered-by"]) && !fromApp(r), r.text.slice(0, 200));
    await api("block", { ip: "81.1.1.4", minutes: 60, note: "" });
    r = await call("/x", { ip: "81.1.1.4", headers: { "sec-fetch-mode": "navigate" } });
    ok("una persona en una IP bloqueada ve que no responde", r.status === 503 && !fromApp(r), r.text.slice(0, 200));
    r = await call("/?id=1%20union%20select%20user,pass%20from%20users", { ip: "81.1.1.4" });
    ok("bloqueada por lo que sea, si ataca le contesta el honeypot", r.status !== 403 && !fromApp(r), r.status);
    ok("los demás pasan igual", fromApp(await call("/x", { ip: "81.1.1.5" })) && fromApp(await call("/login", { ip: "81.1.1.5", method: "POST", body: '{"user":"ana","password":"mi-clave"}', headers: { "content-type": "application/json" } })));
    r = await call("/panel-viejo/entrar", { ip: "81.1.1.6" });
    ok("una ruta del honeypot no llega a la app, ni bloquea", !fromApp(r) && r.status !== 403 && fromApp(await call("/x", { ip: "81.1.1.6" })), r.text.slice(0, 200));
    ok("otro proyecto sin honeypot rechaza", (await call("/.env", { ip: "81.1.1.7", host: "who.co" })).status === 403);
    const key = env.text.match(/AKIA\w+/)[0];
    await call("/x", { ip: "81.1.1.8", headers: { "x-api-key": key } });
    ok("una llave señuelo bloquea desde donde sea", (await say("blocks")).blocks.some((b) => b.ip === "81.1.1.8" && b.rule === "honeypot-key"));
    const seen = await say("honeypot"), visit = seen.visits.find((v) => v.ip === "81.1.1.2");
    ok("la visita, y quién usó su llave", seen.on && visit?.count === 2 && visit.goals.secrets && visit.used[0]?.ip === "81.1.1.8" && seen.total.used === 1, visit);
    const quiet = await say("honeypot", { quiet: true });
    const spans = await Promise.all([24, 168, 720].map((hours) => say("honeypot", { hours })));
    ok("la gráfica por día, semana y mes", spans.map((v) => `${v.days.length}x${v.step / 3_600_000}`).join() === "24x1,28x6,30x24" && spans.every((v) => v.days.reduce((n, d) => n + d[0], 0) === seen.total.visits), spans.map((v) => v.days.length).join());
    ok("el archivo trae las mismas visitas", (await say("honeypot", { all: true })).visits.length === seen.visits.length);
    ok("quien no ataca va aparte, y los días suman lo mismo", (await say("honeypot", { quiet: false })).visits.every((v) => v.hostile) && quiet.visits.every((v) => !v.hostile) && quiet.visits.length === seen.total.quiet && seen.days.length === 30 && seen.days.reduce((n, d) => n + d[0], 0) === seen.total.visits, seen.total);
    await call("/wp-login.php?u=1'+union+select+1,2--", { ip: "81.1.1.2" });
    const both = (await say("honeypot")).visits.find((v) => v.id === visit.id)?.decoys;
    ok("una petición suma en todos los señuelos que busca", both?.env && both.wordpress && both.database, both);
    r = await say("honeypot-visit", { id: visit.id });
    ok("con lo que mandó y lo que se le dio", r.requests.length === 3 && r.requests[0].url === "/.env" && r.requests[0].reply === "env", r);
    ok("la de otro proyecto no se ve", (await api("honeypot-visit", { app: "who", id: visit.id })).status === 404);
    const person = seen.visits.find((v) => v.ip === "81.1.1.4");
    ok("de la persona no queda nada más que la ruta", (await say("honeypot-visit", { id: person.id })).requests[0].headers.length === 0);
    ok("Ataques dice que hay más", (await say("events", { q: "81.1.1.2" })).events.some((e) => e.visit === visit.id));
    ok("borrarlo", (await say("clear-honeypot")).gone > 3 && !(await say("honeypot")).visits.length);
    // un sitio estático: nginx pregunta y, si no pasa, trae la petición entera
    const fixed = async (uri, ip, id, more = {}) => {
      const headers = { "x-original-uri": uri, "x-original-method": more.method ?? "GET", "x-request-id": id };
      const asked = await call("/_waf", { port: 5602, host: "fijo.co", ip, headers });
      return asked.status === 403 ? call("/_waf_refused?" + uri.split("?")[1], { port: 5602, host: "fijo.co", ip, headers: { ...headers, ...more.headers }, method: more.method, body: more.body }) : asked;
    };
    ok("en un estático, apagado, el 403 de siempre", (await fixed("/.env", "82.1.1.1", "h1")).status === 403);
    ok("se prende en un estático", (await api("set-rule", { app: "fijo", id: "honeypot", mode: "block" })).status === 200 && (await say("rules", { app: "fijo" })).rules.some((x) => x.id === "honeypot"));
    r = await fixed("/.env", "82.1.1.2", "h2");
    ok("y contesta el honeypot", r.status === 200 && /AKIA/.test(r.text), r.text.slice(0, 200));
    r = await fixed("/wp-login.php", "82.1.1.2", "h3", { method: "POST", body: "log=admin&pwd=secreta-1", headers: { "content-type": "application/x-www-form-urlencoded" } });
    const still = (await say("honeypot", { app: "fijo" })).visits[0];
    ok("con el cuerpo de lo que manda", still.count === 2 && still.logins.length === 1 && !(await say("honeypot-visit", { app: "fijo", id: still.id })).requests.some((x) => x.headers.some(([k]) => k.startsWith("x-original"))), still);
    ok("quien no ataca pasa", (await fixed("/", "82.1.1.3", "h4")).status === 204);
    ok("un 403 de nginx no es del honeypot", (await call("/_waf_refused", { port: 5602, host: "fijo.co", ip: "82.1.1.2", headers: { "x-original-uri": "/.env", "x-original-method": "GET", "x-request-id": "otro" } })).status === 403);
    // cada señuelo se prende y se apaga
    const fell = async (uri, ip, more = {}) => call(uri, { ip, ...more });
    const json = { "content-type": "application/json" };
    r = await fell("/alfa.php", "84.1.1.1", { method: "POST", body: "cmd=id", headers: { "content-type": "application/x-www-form-urlencoded" } });
    ok("un webshell que no corre nada", r.status === 200 && r.text.includes("uid=33(www-data)"), r.text.slice(0, 200));
    r = await fell("/graphql", "84.1.1.1", { method: "POST", headers: json, body: JSON.stringify({ query: "{ users { email } }" }) });
    ok("un GraphQL falso para quien ya cayó", r.status === 200 && r.text.includes("@example.com"), r.text.slice(0, 200));
    ok("y a los demás les contesta la app", fromApp(await fell("/graphql", "84.1.1.2", { method: "POST", headers: json, body: '{"query":"{ users { email } }"}' })));
    ok("Spring no contesta lo que no existe", (await fell("/actuator/zzcanary", "84.1.1.1")).status === 404);
    const who = (await say("honeypot")).visits.find((v) => v.ip === "84.1.1.1");
    const step = (await say("honeypot-visit", { id: who.id })).requests[0];
    ok("queda el comando y lo que se le respondió", who.commands.includes("id") && step.command === "id" && step.answer.startsWith("uid=33") && step.answer.endsWith("\n") && step.answer_kind.startsWith("text/plain"), step);
    ok("se apaga uno solo", (await api("set-decoy", { id: "webshell", on: false })).status === 200 && (await fell("/alfa.php", "84.1.1.3")).status === 403 && (await fell("/.env", "84.1.1.4")).status === 200);
    ok("y el panel lo sabe", (await say("honeypot")).decoys.some((d) => d.id === "webshell" && !d.on && d.count === 1));
    ok("uno que no existe no", (await api("set-decoy", { id: "nada", on: false })).status === 400 && (await api("set-lured", { id: "manual", to: "all" })).status === 400);
    // los archivos de `honeypot/files` y las entradas de equipos
    ok("lo que la app sí sirve tampoco lo toma el honeypot", fromApp(await call("/vercel.json", { ip: "85.1.1.4" })));
    await api("set-rule", { id: "strict-deploy", mode: "off" });
    r = await fell("/vercel.json", "84.1.1.1");
    ok("un vercel.json falso, con llaves", r.status === 200 && r.headers["content-type"] === "application/json" && /mysql:\/\/app:\w+@/.test(r.json().env.DATABASE_URL), r.text.slice(0, 200));
    const loot = r.json().env.API_KEY;
    ok("y su llave bloquea a quien la use", (await call("/x", { ip: "85.1.1.5", headers: { "x-api-key": loot } })) && (await say("blocks")).blocks.some((b) => b.ip === "85.1.1.5" && b.rule === "honeypot-key"));
    r = await fell("/boaform/admin/formLogin", "84.1.1.8", { method: "POST", body: "username=admin&psd=admin", headers: { "content-type": "application/x-www-form-urlencoded" } });
    ok("un router que dice que la clave no es", r.status === 200 && r.text.includes("Username or password error"), r.text.slice(0, 200));
    ok("una VPN y un correo", (await fell("/remote/login", "84.1.1.8")).text.includes("SSL-VPN") && (await fell("/owa/auth/logon.aspx", "84.1.1.8")).text.includes("sign in"));
    const box = (await say("honeypot")).visits.find((v) => v.ip === "84.1.1.8");
    ok("cada uno cuenta en su señuelo", box?.decoys.router === 1 && box.decoys.vpn === 2 && box.logins.length === 1, box);
    // a quién: por gravedad
    ok("solo a los ataques más graves", (await api("set-lured", { id: "attack:medium", to: "none" })).status === 200 && (await fell("/.aws/credentials", "84.1.1.5")).status === 403 && (await fell("/x?c=;cat%20/etc/passwd", "84.1.1.6")).status !== 403);
    await api("set-lured", { id: "attack:medium", to: null });
    ok("y vuelve a lo normal", (await fell("/.aws/credentials", "84.1.1.7")).status === 200);
    await api("set-rule", { id: "honeypot", mode: "off" });
    ok("apagado rechaza como antes", (await call("/.env", { ip: "81.1.1.9" })).status === 403);
  }

  {
    const say = async (action, data = {}) => (await api(action, { app: "a", ...data })).json();
    const send = (body, ip) => call("/perfil", { method: "POST", ip, headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const about = async (ip) => (await say("events", { q: ip })).events.filter((e) => e.rule === "fields");
    ok("los campos de siempre no avisan", (await send({ nombre: "Ana", edad: 3 }, "83.1.1.1")).status === 200 && !(await about("83.1.1.1")).length);
    ok("un campo nuevo pasa", (await send({ nombre: "Ana", edad: 3, isAdmin: true }, "83.1.1.2")).status === 200);
    let seen = await about("83.1.1.2");
    ok("y queda anotado, sin lo que traía", seen.length === 1 && seen[0].action === "monitored" && JSON.stringify(seen[0]).includes("isAdmin"), JSON.stringify(seen));
    await send({ nombre: "Ana", edad: 3, isAdmin: true }, "83.1.1.3");
    ok("una sola vez", !(await about("83.1.1.3")).length);
    await send({ nombre: "Ana", edad: "tres" }, "83.1.1.4");
    seen = await about("83.1.1.4");
    ok("también si cambia de tipo", JSON.stringify(seen).includes("edad: number → string"), JSON.stringify(seen));
    ok("no se puede poner a rechazar", (await api("set-rule", { app: "a", id: "fields", mode: "deny" })).status >= 400);
    // una ruta que alguna app sí tiene
    ok("si la app sirve .php, pasa", (await call("/tienda.php", { ip: "83.1.1.5" })).status === 200);
  }

  {
    // nota de las rutas, quién las usa, y lo que le falta a la app
    const say = async (action, data = {}) => (await api(action, { app: "a", ...data })).json();
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    const send = (type, ip, body = "{}") => call("/solo", { method: "POST", ip, headers: { "content-type": type }, body });
    for (let i = 0; i < 12; i++) await send("application/json", `96.7.1.${i % 11}`);
    await wait(50);
    let r = (await say("routes")).routes.find((x) => x.route === "POST /solo");
    ok("con pocas solicitudes no hay nota", r.score === null && r.fixes.every((f) => f.left === 7 && !f.settings), JSON.stringify(r));
    for (let i = 0; i < 45; i++) await send("application/json", "96.7.1.1");
    await wait(50);
    r = (await say("routes")).routes.find((x) => x.route === "POST /solo");
    ok("y con 50, sí", r.score > 0 && r.best >= r.score && r.learned === 57, JSON.stringify(r));
    const who = await say("route-people", { route: "POST /solo" });
    ok("los 10 últimos, con cuántas", who.ips.length === 10 && who.ips[0].id === "96.7.1.1" && who.ips[0].count === 46, JSON.stringify(who));
    const set = (settings) => api("set-route", { route: "POST /solo", settings });
    await set({ accepts: ["json"] });
    ok("solo JSON", (await send("text/plain", "96.7.1.1")).status === 415 && (await send("application/json; charset=utf-8", "96.7.1.1")).status === 200 && (await call("/solo", { ip: "96.7.1.1" })).status === 200);
    ok("un tipo que no existe", (await set({ accepts: ["nada"] })).status === 400);
    await send("text/plain", "96.7.3.1");
    ok("de fábrica solo rechaza", (await send("application/json", "96.7.3.1")).status === 200);
    await set({ accepts: ["json"], block: ["type"] });
    ok("o bloquea, si se escoge en la ruta", (await send("text/xml", "96.7.3.2")).status === 415 && (await send("application/json", "96.7.3.2")).status === 403 && (await call("/", { ip: "96.7.3.2", host: "who.co" })).status === 200);
    await set({ limit: 2, block: ["limit"] });
    for (let i = 0; i < 3; i++) await send("application/json", "96.7.3.3");
    ok("igual con su límite", (await call("/x", { ip: "96.7.3.3" })).status === 429);
    ok("y el umbral del aviso se revisa", (await set({ surge: 1 })).status === 400 && (await set({ surge: 3 })).status === 200);
    await set(null);
    const pay = (token) => call("/reservada", { host: "who.co", ip: "96.7.2.1", headers: token && { authorization: `Bearer ${token}` } }).then((x) => x.status);
    await api("set-route", { app: "who", route: "GET /reservada", settings: { customers: ["c1"] } });
    ok("solo un cliente", (await pay("ana")) === 200 && (await pay("aparte")) === 403 && (await pay()) === 403, `${await pay("ana")} ${await pay("aparte")} ${await pay()}`);
    await api("set-route", { app: "who", route: "GET /reservada", settings: null });

    const got = await call("/filtra", { ip: "96.7.1.1" });
    ok("la respuesta pasa intacta", got.bytes.length === Number(got.headers["content-length"]) && JSON.parse(gunzipSync(got.bytes)).relleno.length === 200_000);
    // en modo de depuración la primera lectura tarda
    let f;
    for (let i = 0; i < 40 && !f?.findings.some((x) => x.id === "secrets"); i++) (await wait(100), (f = await say("findings")));
    const leak = f.findings.find((x) => x.id === "secrets");
    ok("ve que devuelve una contraseña", leak?.place === "GET /filtra" && leak.what.join() === "password" && leak.state === "open", JSON.stringify(f));
    ok("sin guardarla", !JSON.stringify(f).includes("gato1234"));
    ok("y la versión", f.findings.some((x) => x.id === "version" && x.what[0] === "Express") && f.score < 70, String(f.score));
    const before = f.score;
    await api("set-finding", { id: "secrets", place: "GET /filtra", state: "solved" });
    f = await say("findings");
    ok("marcada como solucionada, sube la nota", f.score === before + 30 && f.findings.find((x) => x.id === "secrets").state === "solved", JSON.stringify(f.score));
    ok("queda en la auditoría", (await say("audit")).entries[0].action === "set-finding", JSON.stringify((await say("audit")).entries?.[0]));
    ok("una que no existe", (await api("set-finding", { id: "secrets", place: "GET /otra", state: "fine" })).status === 404);
  }

  const keep = new http.Agent({ keepAlive: true, maxSockets: 50 });
  const t = Date.now(), n = 5000;
  const out = await Promise.all(Array.from({ length: 50 }, async (_, k) => { let bad = 0; for (let i = 0; i < n / 50; i++) bad += (await call("/x", { agent: keep, ip: `10.0.${k}.1` })).status !== 200; return bad; }));
  ok(`${n} solicitudes a la vez (${Math.round((n / (Date.now() - t)) * 1000)}/s)`, out.every((b) => !b), String(out));
  keep.destroy();
  const last = call("/stream");
  await new Promise((r) => setTimeout(r, 150));
  waf.kill("SIGTERM");
  ok("apagar no corta una respuesta", (await last.catch(() => ({}))).text === "0\n1\n2\n3\n");
  ok("y deja de recibir", await call("/").then(() => false, () => true));
} finally {
  waf.kill();
  app.closeAllConnections();
  app.close();
}
console.log(failed ? `${failed} fallas` : "todo bien");
process.exit(failed ? 1 : 0);
