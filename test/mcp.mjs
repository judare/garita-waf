// El MCP del cloud con un agente de verdad: `node test/mcp.mjs <waf> <garita-cloud>`. Puertos propios, carpeta temporal y un Resend de mentira.
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.title = "garita-test-mcp";
const [WAF, CLOUD] = process.argv.slice(2);
const dir = mkdtempSync(join(tmpdir(), "garita-mcp-"));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (check, ms = 10_000) => {
  for (const end = Date.now() + ms; Date.now() < end; await wait(50)) { const got = await Promise.resolve().then(check).catch(() => false); if (got) return got; }
  return false;
};
const listen = (port, handler) => new Promise((r) => { const s = http.createServer(handler).listen(port, "127.0.0.1", () => r(s)); });
const letters = [];
const resend = await listen(5851, async (req, res) => {
  let text = "";
  for await (const p of req) text += p;
  letters.push(JSON.parse(text));
  res.writeHead(200, { "content-type": "application/json" }).end('{"id":"1"}');
});
const app = await listen(5852, (req, res) => { req.resume(); res.writeHead(200).end("hola"); });

const BASE = "http://127.0.0.1:5850";
writeFileSync(join(dir, "resend.key"), "re_prueba\n");
writeFileSync(join(dir, "garita.toml"), `listen="127.0.0.1:5850"\ndata_dir="${dir}/cloud"\nurl="${BASE}"\n[mail]\nfrom="G <g@x.co>"\nurl="http://127.0.0.1:5851/"\n[reputation]\nabuseipdb=""\nipsum=""\n[location]\ncloudflare=""\napple=""\nstarlink=""\n`);
const home = join(dir, "uno");
mkdirSync(home);
const project = (id, name, host) => `[[apps]]\nid="${id}"\nname="${name}"\nhosts=["${host}"]\nupstream="127.0.0.1:5852"\n`;
writeFileSync(join(home, "waf.toml"), `proxy_listen="127.0.0.1:5853"\ncheck_listen="127.0.0.1:5854"\ndata_dir="${home}/data"\nlists="${home}"\n[cloud]\nurl="${BASE}"\nkey="${home}/key"\n${project("tienda", "Tienda", "a.co")}${project("blog", "Mi Blog", "b.co")}`);
const running = new Set();
const run = (bin, args) => {
  const child = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, CREDENTIALS_DIRECTORY: dir } });
  child.said = "";
  for (const out of [child.stdout, child.stderr]) out.on("data", (d) => (child.said += d));
  running.add(child);
  child.on("exit", () => running.delete(child));
  return child;
};
const call = (url, { method = "GET", headers = {}, body, ip = "9.1.1.1" } = {}) =>
  new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers: { "x-real-ip": ip, ...headers } }, (res) => {
      let text = "";
      res.on("data", (d) => (text += d));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on("error", reject);
    req.end(body);
  });
const api = async (action, data = {}, token = "") => {
  const r = await call(`${BASE}/api/${action}`, { method: "POST", body: JSON.stringify(data), headers: { authorization: `Bearer ${token}` } });
  return { status: r.status, ...(r.text ? JSON.parse(r.text) : {}) };
};
const visit = (path, ip, host = "a.co") => call(`http://127.0.0.1:5853${path}`, { ip, headers: { host } });
const post = (body, key) => call(`${BASE}/mcp`, { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, body: typeof body === "string" ? body : JSON.stringify(body) });
const rpc = async (method, params, key) => JSON.parse((await post({ jsonrpc: "2.0", id: 1, method, params }, key)).text);
/** Una herramienta: lo que contesta, o `{ failed }`. */
const use = async (key, name, args = {}) => {
  const { result, error } = await rpc("tools/call", { name, arguments: args }, key);
  if (error) return { failed: error.message };
  const text = result.content[0].text;
  if (result.isError) return { failed: text };
  try { return JSON.parse(text); } catch { return { text }; }
};
const account = async (email) => {
  const who = { email, password: `clave-larga-${email}` };
  await api("signup", who);
  const letter = await until(() => letters.find((l) => l.to[0] === email));
  return { ...who, token: (await api("verify", { ...who, code: letter.subject.match(/\d{6}/)[0] })).token };
};
let failed = 0;
const ok = (name, pass, extra = "") => { if (!pass) failed++; console.log(pass ? "ok  " : "FALLA", name, pass ? "" : JSON.stringify(extra)); };

try {
  const cloud = run(CLOUD, [join(dir, "garita.toml")]);
  await until(() => call(`${BASE}/health`).then((r) => r.text === "ok"));
  const ana = await account("ana@x.co"), beto = await account("beto@x.co");
  const agent = await api("add-agent", { name: "Servidor uno" }, ana.token);
  writeFileSync(join(home, "key"), agent.key);

  // llaves
  const make = (who, data) => api("add-mcp-key", { name: "Claude", password: who.password, ...data }, who.token);
  ok("sacar una pide la clave", (await make(ana, { password: "mala" })).status === 400);
  const read = await make(ana), full = await make(ana, { name: "Con permiso", write: true });
  ok("la llave", /^gm_[0-9a-f]{48}$/.test(read.key) && !readFileSync(join(dir, "cloud/users.json"), "utf8").includes(read.key), read);
  const R = read.key, W = full.key;

  // protocolo
  ok("sin llave no entra", (await post({}, "gm_x")).status === 401 && (await post({}, ana.token)).status === 401 && (await post({}, agent.key)).status === 401);
  ok("la llave no abre el panel", (await api("me", {}, R)).status === 401);
  ok("GET y DELETE no", (await call(`${BASE}/mcp`)).status === 405 && (await call(`${BASE}/mcp`, { method: "DELETE" })).status === 405);
  let r = await rpc("initialize", { protocolVersion: "2025-03-26" }, R);
  ok("saluda", r.result.protocolVersion === "2025-03-26" && r.result.serverInfo.name === "garita" && r.result.instructions, r);
  ok("versión desconocida: la última", (await rpc("initialize", { protocolVersion: "1999" }, R)).result.protocolVersion === "2025-06-18");
  r = await post({ jsonrpc: "2.0", method: "notifications/initialized" }, R);
  ok("un aviso no se contesta", r.status === 202 && r.text === "");
  ok("errores del protocolo", JSON.parse((await post("{", R)).text).error.code === -32700 && (await rpc("nada", {}, R)).error.code === -32601 && (await rpc("tools/call", { name: "nada" }, R)).error.code === -32602);
  r = JSON.parse((await post([{ jsonrpc: "2.0", id: 1, method: "ping" }, { jsonrpc: "2.0", id: 2, method: "ping" }], R)).text);
  ok("un lote", r.length === 2 && r[1].id === 2);
  const tools = async (key) => (await rpc("tools/list", {}, key)).result.tools;
  const some = await tools(R), all = await tools(W);
  ok("la de solo lectura ni ve las que cambian", some.every((t) => t.annotations.readOnlyHint) && all.length > some.length && all.some((t) => t.name === "save_rule"));

  // sin agente
  ok("sin conexión lo dice", /sin conexión/.test((await use(R, "list_rules")).failed));
  run(WAF, [join(home, "waf.toml")]);
  await until(() => visit("/").then((r) => r.status === 200));
  run(WAF, ["connect", join(home, "waf.toml")]);
  await until(async () => (await use(R, "list_servers")).servers[0].online);
  r = await use(R, "list_servers");
  ok("servidores y proyectos", r.servers.length === 1 && r.servers[0].apps.map((a) => a.id).join() === "tienda,blog", r);
  r = await use(R, "list_rules");
  ok("con dos proyectos pide cuál", /tienda/.test(r.failed) && /Mi Blog/.test(r.failed), r);
  ok("uno que no existe", /project/.test((await use(R, "list_rules", { project: "otro" })).failed));
  ok("por nombre", (await use(R, "list_rules", { project: "mi blog" })).rules?.length > 20);
  const T = { project: "tienda" };

  // ver
  await visit("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "7.1.1.1");
  await visit("/productos", "7.1.1.9");
  r = await use(R, "list_attacks", T);
  ok("ataques", r.events?.length === 1 && r.events[0].ip === "7.1.1.1", r);
  ok("qué hacía esa IP", !(await use(R, "get_ip_activity", { ...T, ip: "7.1.1.1", at: r.events[0].at })).failed);
  r = await use(R, "list_requests", { ...T, ip: "7.1.1.9" });
  ok("solicitudes de una IP", r.requests?.length === 1 && r.requests[0].url === "/productos", r);
  ok("con tope", (await use(R, "list_requests", { ...T, limit: 1 })).requests.length === 1);
  for (const [name, args] of [["get_overview"], ["get_traffic", { hours: 1 }], ["list_blocks"], ["list_routes"], ["list_trusted"], ["list_networks"], ["get_country", { country: "co" }]]) {
    r = await use(R, name, { ...T, ...args });
    ok(name, !r.failed, r);
  }
  ok("la guía de reglas", /request/.test((await use(R, "rule_guide")).text));
  ok("un dato mal escrito", /Unknown argument `ipp`/.test((await use(W, "block_ip", { ...T, ipp: "1.1.1.1" })).failed) && /Missing `ip`/.test((await use(W, "block_ip", T)).failed));

  // reglas propias
  const code = "return request.path === '/cerrado'";
  await visit("/cerrado", "7.1.2.1");
  r = await use(R, "try_rule", { ...T, code });
  ok("probar una regla", r.count === 1 && r.hits[0].url === "/cerrado", r);
  ok("una que no compila", !!(await use(R, "try_rule", { ...T, code: "return (" })).fault);
  ok("con solo lectura no se guarda", /read-only/.test((await use(R, "save_rule", { ...T, name: "x", code })).failed));
  r = await use(W, "save_rule", { ...T, name: "cerrado", code });
  const mine = async () => (await use(R, "list_rules", T)).custom;
  ok("nueva: solo registra", r.id && (await mine())[0].mode === "monitor" && (await visit("/cerrado", "7.1.2.2")).status === 200, r);
  await use(W, "save_rule", { ...T, id: r.id, mode: "block" });
  const now = (await mine())[0];
  ok("pasarla a bloquear conserva lo demás", now.mode === "block" && now.code === code && now.name === "cerrado" && (await visit("/cerrado", "7.1.2.3")).status === 403, now);
  ok("quitarla", (await use(W, "remove_rule", { ...T, id: r.id })).text === "Done" && !(await mine()).length && !!(await use(W, "remove_rule", { ...T, id: r.id })).failed);

  // bloquear
  ok("bloquear una IP, un día", (await use(W, "block_ip", { ...T, ip: "7.1.3.1", note: "prueba" })).text === "Done" && (await visit("/", "7.1.3.1")).status === 403);
  r = (await use(R, "list_blocks", T)).blocks.find((b) => b.ip === "7.1.3.1");
  ok("con fin, y solo en ese proyecto", Math.abs(r.until - r.at - 864e5) < 1000 && (await visit("/", "7.1.3.1", "b.co")).status === 200, r);
  ok("desbloquearla", (await use(W, "unblock_ip", { ...T, ip: "7.1.3.1", reason: "es de la oficina" })).text === "Done" && (await visit("/", "7.1.3.1")).status === 200);
  ok("y su motivo queda en los cambios", JSON.stringify(await use(W, "list_changes", T)).includes("es de la oficina"));
  ok("nadie bloquea su propia IP", !!(await use(W, "block_ip", { ...T, ip: "9.1.1.1" })).failed);
  ok("con solo lectura no se bloquea", /read-only/.test((await use(R, "block_ip", { ...T, ip: "7.1.3.2" })).failed) && (await visit("/", "7.1.3.2")).status === 200);

  // ajustes
  await use(W, "set_route", { ...T, route: "get /productos", limit: 500 });
  await use(W, "set_route", { ...T, route: "GET /productos", off: true });
  r = (await use(R, "list_routes", { ...T, special: true })).routes;
  ok("una ruta: lo que no se manda queda", r?.length === 1 && r[0].settings.limit === 500 && r[0].settings.off && (await visit("/productos", "7.1.4.1")).status === 503, r);
  await use(W, "set_route", { ...T, route: "GET /productos", reset: true });
  ok("y vuelve a lo normal", (await visit("/productos", "7.1.4.1")).status === 200);
  await use(W, "set_project", { ...T, mode: "monitor" });
  r = (await use(R, "list_servers")).servers[0].apps;
  ok("el proyecto en solo registrar, el otro igual", r[0].mode === "monitor" && r[1].mode === "block", r);
  ok("una regla de fábrica", (await use(W, "set_rule", { ...T, id: "country", mode: "off" })).text === "Done" && (await use(R, "list_rules", T)).rules.find((x) => x.id === "country").mode === "off");
  r = await use(W, "save_group", { ...T, name: "Oficina", members: ["7.5.5.0/24"] });
  ok("un grupo", r.id && (await use(R, "list_trusted", T)).groups[0].name === "Oficina" && (await use(W, "remove_group", { ...T, id: r.id })).text === "Done", r);
  await use(W, "set_project", { ...T, mode: "block" });
  await use(W, "set_rule", { ...T, id: "honeypot", mode: "block" });
  ok("rutas del honeypot", (await use(W, "set_honeypot_routes", { ...T, routes: ["/panel-viejo"] })).text === "Done" && (await visit("/panel-viejo", "7.9.9.9")).status !== 403);
  r = await use(R, "list_honeypot", T);
  ok("quién cayó en el honeypot", r.visits?.[0]?.ip === "7.9.9.9" && (await use(R, "get_honeypot_visit", { ...T, id: r.visits[0].id })).requests[0].url === "/panel-viejo", r);
  ok("apagar un señuelo y escoger quién entra", (await use(W, "set_decoy", { ...T, decoy: "git", on: false })).text === "Done" && (await use(W, "set_honeypot_who", { ...T, origin: "attack:low", to: "none" })).text === "Done");
  r = await use(R, "list_honeypot", T);
  ok("y se ve", r.decoys.some((d) => d.id === "git" && !d.on) && r.who.some((w) => w.id === "attack:low" && w.to === "none"), r);
  await use(W, "set_rule", { ...T, id: "honeypot", mode: "off" });
  ok("cuánto dura un bloqueo", (await use(W, "set_block_times", { ...T, low: 60 })).text === "Done" && (r = (await use(R, "list_rules", T)).bans)?.low === 60 && r.medium === 10_080, r);
  ok("turnos", (await use(W, "set_turns", { ...T, by: "customer", shared: true, linger: 2 })).text === "Done");
  ok("trampas y confianza", (await use(W, "set_traps", { ...T, traps: ["/viejo/*"] })).text === "Done" && (await use(W, "trust_ip", { ...T, ip: "7.6.6.6" })).text === "Done" && (await use(W, "untrust_ip", { ...T, ip: "7.6.6.6" })).text === "Done");

  r = (await use(R, "list_changes", T)).entries;
  ok("cada cambio, con la llave que lo hizo", r[0].action === "distrust" && r[0].target === "7.6.6.6" && r.every((e) => e.by === ana.email && e.via.startsWith("mcp:")) && r.some((e) => e.action === "remove-group" && e.target === "Oficina") && !(await use(R, "list_changes", { ...T, q: "7.6.6.6" })).entries.some((e) => e.target !== "7.6.6.6"), r[0]);

  // aislamiento y límites
  const his = (await make(beto, { write: true })).key;
  ok("otra cuenta no ve ni toca", !(await use(his, "list_servers")).servers.length && !!(await use(his, "list_rules", { server: agent.id, ...T })).failed && !!(await use(his, "block_ip", { server: agent.id, ...T, ip: "7.7.7.7" })).failed);
  ok("ni quita las llaves de otro", (await api("remove-mcp-key", { id: read.id }, beto.token)).status === 400);
  const kept = readdirSync(join(dir, "cloud"));
  ok("el cloud no guarda nada de los proyectos", kept.join() === "users.json" && !/Tienda|7\.1\.|cerrado|script/.test(readFileSync(join(dir, "cloud/users.json"), "utf8")));
  ok("ni lo escribe en su registro", cloud.said.includes("cambio por MCP") && !/Tienda|7\.1\.|cerrado|gm_/.test(cloud.said), cloud.said);
  r = [];
  for (let i = 0; i < 130; i++) r.push(await use(his, "rule_guide"));
  ok("tope por minuto", !r[0].failed && !!r.at(-1).failed && !(await use(R, "rule_guide")).failed);
  r = (await api("mcp-keys", {}, ana.token));
  ok("la lista de llaves, sin la llave", r.url === `${BASE}/mcp` && r.keys.length === 2 && r.keys.every((k) => k.used > 0 && !("key" in k)) && r.keys[1].write, r);
  await api("remove-mcp-key", { id: read.id }, ana.token);
  ok("quitada, no sirve", (await post({}, R)).status === 401);
  await api("remove-me", { password: ana.password }, ana.token);
  ok("borrada la cuenta, tampoco", (await post({}, W)).status === 401);
} finally {
  running.forEach((c) => c.kill("SIGKILL"));
  for (const s of [resend, app]) (s.closeAllConnections(), s.close());
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `${failed} fallas` : "todo bien");
process.exit(failed ? 1 : 0);
