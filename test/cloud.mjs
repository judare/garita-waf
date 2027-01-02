// El cloud con agentes de verdad: `node test/cloud.mjs <waf> <garita-cloud> [carpeta de mysql]` (con la carpeta, guardando en una base). Usa puertos propios, carpetas temporales y un Resend de mentira.
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mysql } from "./mysql.mjs";

process.title = "garita-test";
const [WAF, CLOUD, MYSQL] = process.argv.slice(2);
const dir = mkdtempSync(join(tmpdir(), "garita-"));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (check, ms = 10_000) => {
  for (const end = Date.now() + ms; Date.now() < end; await wait(50)) { const got = await Promise.resolve().then(check).catch(() => false); if (got) return got; }
  return false;
};
const listen = (port, handler) => new Promise((r) => { const s = http.createServer(handler).listen(port, "127.0.0.1", () => r(s)); });
let arrive;
const feed = new Promise((done) => (arrive = done));
const letters = [];
/** Lo que llegó a los chats */
const said = [];
let chatted = false, broken = false;
const resend = await listen(5811, async (req, res) => {
  if (req.url === "/releases/latest") return res.writeHead(302, { location: "https://github.com/x/y/releases/tag/v9.8.7" }).end();
  if (req.url === "/abuse") return res.end("# nota\n6.6.6.1   # PL AS1\n6.6.6.2\n");
  if (/^\/(api\.telegram\.org|hooks\.slack\.com|discord\.com)\//.test(req.url)) {
    let text = "";
    for await (const p of req) text += p;
    if (req.url.endsWith("/getUpdates")) return res.end(JSON.stringify({ ok: true, result: chatted ? [{ message: { chat: { id: -55, title: "Guardia" } } }] : [] }));
    said.push({ url: req.url, ...JSON.parse(text) });
    return res.writeHead(broken && req.url.includes("discord") ? 404 : 200).end("ok");
  }
  // llega cuando los servidores ya están conectados
  if (req.url === "/networks") return void feed.then(() => res.end("# red,país\n57.9.1.0/25,CU,,La Habana,\n57.9.1.128/25,CU,,,\n57.9.1.7/32,CO,,,\n10.0.0.0/8,CU,,,\n"));
  if (req.url === "/nothing") return res.end("<html>");
  if (req.url === "/ipsum") return res.end("# nota\n6.6.6.1\t3\n6.6.6.3\t1\n");
  let text = "";
  for await (const p of req) text += p;
  letters.push({ ...JSON.parse(text), key: req.headers.authorization });
  res.writeHead(200, { "content-type": "application/json" }).end('{"id":"1"}');
});
const app = await listen(5812, (req, res) => { req.resume(); res.writeHead(200).end("hola"); });

const URL_ = "http://127.0.0.1:5810/garita";
writeFileSync(join(dir, "resend.key"), "re_prueba\n");
const db = MYSQL && (await mysql(MYSQL));
if (db) writeFileSync(join(dir, "db.url"), db.url);
writeFileSync(join(dir, "garita.toml"), `listen="127.0.0.1:5810"\ndata_dir="${dir}/cloud"\nurl="${URL_}"\nagents_per_user=2\nreviewers=["Beto@x.co"]\nchats="http://127.0.0.1:5811/"\nreleases="http://127.0.0.1:5811/releases/latest"\n[reputation]\nabuseipdb="http://127.0.0.1:5811/abuse"\nipsum="http://127.0.0.1:5811/ipsum"\n[location]\ncloudflare="http://127.0.0.1:5811/networks"\napple="http://127.0.0.1:5811/nothing"\nstarlink=""\n[mail]\nfrom="G <g@x.co>"\nurl="http://127.0.0.1:5811/"\n`);
const running = new Set();
const run = (bin, args, env) => {
  const child = spawn(bin, args, { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, ...env } });
  child.said = "";
  child.stderr.on("data", (d) => (child.said += d));
  running.add(child);
  child.on("exit", () => running.delete(child));
  return child;
};
const stop = (child) => new Promise((r) => (child.exitCode !== null ? r() : (child.on("exit", r), child.kill("SIGTERM"))));
process.on("exit", () => running.forEach((c) => c.kill("SIGKILL")));
const startCloud = () => run(CLOUD, [join(dir, "garita.toml")], { CREDENTIALS_DIRECTORY: dir });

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
const api = async (action, data = {}, { token = "", agent = "", ip } = {}) => {
  const r = await call(`${URL_}/api/${action}`, { method: "POST", ip, body: JSON.stringify(data), headers: { authorization: `Bearer ${token}`, "x-agent": agent } });
  return { status: r.status, ...(r.text ? JSON.parse(r.text) : {}) };
};
/** Un servidor con su WAF y su `waf connect`. */
const server = (name, port) => {
  const home = join(dir, name);
  mkdirSync(home);
  writeFileSync(join(home, "waf.toml"), `proxy_listen="127.0.0.1:${port}"\ncheck_listen="127.0.0.1:${port + 1}"\ndata_dir="${home}/data"\nlists="${home}"\n[cloud]\nurl="${URL_}"\nkey="${home}/key"\n[[apps]]\nid="tienda"\nname="Tienda ${name}"\nhosts=["a.co"]\nupstream="127.0.0.1:5812"\n`);
  return { home, waf: run(WAF, [join(home, "waf.toml")]), visit: (path, ip) => call(`http://127.0.0.1:${port}${path}`, { ip, headers: { host: "a.co" } }), connect: (key) => (writeFileSync(join(home, "key"), key), run(WAF, ["connect", join(home, "waf.toml")])) };
};
const codeIn = (letter) => letter.subject.match(/\d{6}/)[0];
const letterTo = (to, n = 0) => until(() => letters.filter((l) => l.to[0] === to)[n]);
const totp = (secret, step = 0) => {
  const bits = [...secret].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const at = Buffer.alloc(8);
  at.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + step));
  const hash = createHmac("sha1", key).update(at).digest();
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
};
/** Todo lo que guarda: su carpeta y su base. */
const kept = () => (db ? db.dump() : "") + readdirSync(join(dir, "cloud"), { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => join(f.parentPath, f.name)).map((f) => readFileSync(f, "utf8")).join();
/** Con base, la carpeta solo tiene una copia de las redes corregidas. */
const CLEAN = db ? "places.json" : "users.json";
/** Lo que hay en su carpeta, sin las listas públicas. */
const inCloud = () => readdirSync(join(dir, "cloud")).filter((f) => !["reputation", "location"].includes(f)).join();
let failed = 0;
const ok = (name, pass, extra = "") => { if (!pass) failed++; console.log(pass ? "ok  " : "FALLA", name, pass ? "" : JSON.stringify(extra)); };

try {
  let cloud = startCloud();
  ok("arranca", await until(() => call(`${URL_}/health`).then((r) => r.text === "ok", () => false)), cloud.said);
  ok("la raíz lleva al panel", (await call(`${URL_}/`)).headers.location === "/garita/app");
  ok("sin /app también llega", (await call(`${URL_}/0123456789ab/tienda/stream?cc=CO`)).headers.location === "/garita/app/0123456789ab/tienda/stream?cc=CO" && (await call(`${URL_}/nada`)).status === 404 && (await call(`${URL_}/here`)).status === 404);
  let r = await call(`${URL_}/app/0123456789ab/tienda/ataques?q=x`);
  ok("sus archivos se piden desde la raíz", r.text.includes('src="/garita/app.js"') && !r.text.includes('"./'));
  ok("el panel, con su CSP", r.status === 200 && r.text.includes("<title>Garita") && r.headers["content-security-policy"].includes("default-src 'none'"));
  ok("sin la barra redirige", (await call(URL_)).headers.location === "/garita/");
  ok("banderas", (await call(`${URL_}/flags/co.svg`)).headers["content-type"] === "image/svg+xml");
  ok("nada sin sesión", (await api("agents")).status === 401 && (await api("events", {}, { token: "x" })).status === 401);

  // cuentas
  const ana = { email: "ana@x.co", password: "clave-de-ana-1" }, beto = { email: "beto@x.co", password: "clave-de-beto-1" };
  ok("correo o clave que no sirven", (await api("signup", { ...ana, email: "ana" })).status === 400 && (await api("signup", { ...ana, password: "corta" })).status === 400);
  r = await api("signup", ana);
  ok("registrarse pide el código", r.status === 200 && !r.token && !r.mfa, r);
  ok("sin confirmar no entra", (await api("login", ana)).status === 403);
  const code = codeIn(await letterTo(ana.email));
  ok("código malo", (await api("verify", { ...ana, code: "x" })).status === 400);
  ok("el código solo sirve con su clave", (await api("verify", { ...ana, password: "otra-clave-123", code })).status === 400);
  let me = { token: (await api("verify", { ...ana, code })).token };
  ok("con el código entra", me.token?.length === 64);
  r = await api("signup", { ...ana, password: "clave-de-otro-1" });
  ok("un correo con cuenta no se delata", r.status === 200 && !r.token && !!(await until(() => letters.some((l) => l.subject.includes("Ya tienes"))))  && !!(await api("login", ana)).token);
  ok("clave mala o cuenta que no existe, lo mismo", (await api("login", { ...ana, password: "mala" })).error === (await api("login", { ...ana, email: "nadie@x.co" })).error);
  await api("signup", beto, { ip: "9.2.2.2" });
  const other = { token: (await api("verify", { ...beto, code: codeIn(await letterTo(beto.email)) }, { ip: "9.2.2.2" })).token };

  // agentes
  const uno = server("uno", 5820), dos = server("dos", 5830);
  await until(() => uno.visit("/").then((r) => r.status === 200, () => false));
  let { id, key } = await api("add-agent", { name: "Servidor uno" }, me);
  ok("la llave", /^gk_[0-9a-f]{48}$/.test(key) && !kept().includes(key));
  const mine = { ...me, agent: id };
  const list = async (who = me) => (await api("agents", {}, who)).agents;
  r = (await list())[0];
  ok("sin conectar se ve apagado", !r.online && r.seen === 0 && r.apps === null, r);
  ok("y no contesta", (await api("events", { app: "tienda" }, mine)).status === 503);
  let line = uno.connect(key);
  const online = (want, who = me) => until(async () => (await list(who))[0].online === want);
  ok("se conecta", await online(true), line.said);
  r = (await list())[0];
  ok("dice cuál es la última versión publicada", (await api("agents", {}, me)).latest === "9.8.7");
  ok("y trae sus proyectos", r.apps?.[0].name === "Tienda uno" && r.version, r);

  // lo del agente, por su conexión
  await uno.visit("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "7.1.1.1");
  r = await api("events", { app: "tienda" }, mine);
  ok("los ataques salen del agente", r.events?.length === 1 && r.events[0].ip === "7.1.1.1", r);
  ok("un ajuste llega y vale", (await uno.visit("/", "7.1.1.2")).status === 200 && (await api("block", { app: "tienda", ip: "7.1.1.2", minutes: 60, note: "" }, mine)).status === 200 && (await uno.visit("/", "7.1.1.2")).status === 403);
  ok("nadie bloquea la IP que está usando", (await api("block", { app: "tienda", ip: "9.1.1.1", minutes: 60, note: "" }, mine)).status === 409);
  await api("set-custom", { app: "tienda", name: "cerrado", code: "return request.path === '/cerrado'", conditions: null, mode: "block" }, mine);
  ok("una regla propia también", (await uno.visit("/cerrado", "7.1.1.3")).status === 403 && (await uno.visit("/abierto", "7.1.1.4")).status === 200);
  r = await api("audit", { app: "tienda" }, mine);
  ok("la auditoría dice quién, desde dónde y qué", r.entries?.length === 2 && r.entries.every((e) => e.by === ana.email && e.via === "panel" && e.ip === "9.1.1.1") && r.entries[0].target === "cerrado" && r.entries[1].target === "7.1.1.2" && r.entries[1].changes.some((c) => c.field === "blocked" && !c.from && c.to), r);
  await api("set-rule", { app: "tienda", id: "vpn", mode: "off" }, mine);
  await api("set-rule", { app: "tienda", id: "vpn", mode: "off" }, mine);
  await api("set-rule", { app: "tienda", id: "tor", mode: "raro" }, mine);
  r = await api("audit", { app: "tienda", actions: ["set-rule"] }, mine);
  ok("lo que no cambió o no se pudo no se anota", r.entries.length <= 1 && !JSON.stringify(r).includes("raro"), r);
  r = await Promise.all(Array.from({ length: 60 }, () => api("overview", { app: "tienda", hours: 24 }, mine)));
  ok("60 preguntas a la vez por una conexión", r.every((x) => x.status === 200 && x.total), r.find((x) => x.status !== 200));
  ok("una acción inventada", (await api("no-existe", {}, mine)).status === 404 && (await api("..%2fx", {}, mine)).status === 400);

  // aislamiento
  ok("nadie ve ni toca el de otro", (await list(other)).length === 0 && (await Promise.all([["events", { app: "tienda" }], ["remove-agent", { id }], ["new-key", { id }], ["rename-agent", { id, name: "x" }], ["watch-agent", { id, watch: false }]].map(([a, d]) => api(a, d, { ...other, agent: id })))).every((x) => x.status === 400));
  const second = await api("add-agent", { name: "Servidor de Beto" }, other);
  const his = dos.connect(second.key);
  await online(true, other);
  await dos.visit("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "7.2.2.2");
  r = await api("events", { app: "tienda" }, { ...other, agent: second.id });
  ok("cada quien con lo suyo", r.events.length === 1 && r.events[0].ip === "7.2.2.2" && (await api("events", { app: "tienda" }, mine)).events.every((e) => e.ip !== "7.2.2.2"));
  ok("llave inventada", (await call(`${URL_}/agent/connect`, { headers: { authorization: "Bearer gk_x", "x-instance": "a", "sec-websocket-key": "a" } })).status === 401);

  // equipo de un proyecto
  await uno.visit("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "7.1.1.9");
  const team = { agent: id, app: "tienda" }, inviteTo = async (email, role, who = me) => { const n = letters.length, r = await api("team-invite", { ...team, email, role }, who); return { ...r, letter: letters.slice(n).find((l) => l.to[0] === email) }; };
  const keyIn = (l) => l.text.match(/\/app\/invitacion\/(\w+)/)[1];
  ok("nadie invita a lo de otro", (await inviteTo("caro@x.co", "admin", other)).status === 400 && (await api("team", team, other)).status === 400);
  ok("ni a un proyecto o un permiso que no hay", (await api("team-invite", { ...team, app: "otra", email: "caro@x.co" }, me)).status === 400 && (await inviteTo("caro@x.co", "dueño")).status === 400);
  r = await inviteTo(beto.email, "view");
  ok("la invitación llega por correo, y el panel no da el enlace", r.status === 200 && !r.link && r.letter.subject.includes("Tienda uno") && r.letter.text.includes(ana.email), r);
  let invite = keyIn(r.letter);
  ok("el enlace dice de qué es", await api("invited", { invite }).then((i) => i.known && i.project === "Tienda uno" && i.email === beto.email && i.role === "view"));
  ok("sin aceptar no ve nada", (await api("events", { app: "tienda" }, { ...other, agent: id })).status === 400);
  ok("no le sirve a otra cuenta", (await api("join", { invite }, me)).status === 409);
  const guest = { ...other, agent: id };
  ok("al aceptar entra, una vez", (await api("join", { invite }, other)).app === "tienda" && (await api("join", { invite }, other)).status === 400);
  ok("un invitado no ve el código ni la memoria", (await api("code", { app: "tienda" }, guest)).status === 403 && (await api("set-code", { app: "tienda", code: "", on: true }, guest)).status === 403 && (await api("memory", { app: "tienda" }, guest)).status === 403);
  r = (await list(other)).find((a) => a.id === id);
  ok("ve ese proyecto y de quién es", r.owner === ana.email && r.apps.length === 1 && r.apps[0].role === "view" && r.apps[0].people === 2, r);
  ok("ve los ataques", (await api("events", { app: "tienda" }, guest)).events?.length > 0);
  const edits = [["block", { app: "tienda", ip: "7.8.8.8", minutes: 5 }], ["set-app", { id: "tienda", mode: "off" }], ["set-rule", { app: "tienda", id: "vpn", mode: "off" }], ["try-custom", { app: "tienda", code: "return true" }], ["set-alerts", { app: "tienda", on: false, all: false, off: [] }], ["alerts", {}]];
  ok("solo ver no cambia nada", (await Promise.all(edits.map(([a, d]) => api(a, d, guest)))).every((x) => x.status === 403));
  ok("ni toca el servidor", (await Promise.all([["remove-agent", { id }], ["new-key", { id }], ["rename-agent", { id, name: "x" }]].map(([a, d]) => api(a, d, guest)))).every((x) => x.status === 400));
  const person = (await api("team", team, me)).people[0];
  const png = Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), Buffer.alloc(50)]).toString("base64");
  const photo = async (who) => { const a = (await list(who)).find((a) => a.id === id).apps.find((p) => p.id === "tienda"); return { ...a, got: await call(`${URL_}/${a.icon}`) }; };
  ok("quien solo ve no cambia la foto, ni nadie de afuera", (await api("set-icon", { ...team, image: png }, guest)).status === 403 && (await api("set-icon", { ...team, image: png })).status === 401 && !(await photo(me)).photo);
  ok("la foto: solo imágenes, y de un proyecto que exista", (await Promise.all([{ ...team, image: Buffer.from("<svg onload=alert(1)>").toString("base64") }, { ...team, image: "no es" }, { ...team, image: Buffer.concat([Buffer.from(png, "base64"), Buffer.alloc(41_000)]).toString("base64") }, { ...team, app: "otra", image: png }].map((d) => api("set-icon", d, me)))).every((x) => x.status === 400));
  await api("set-icon", { ...team, image: png }, me);
  r = await photo(guest);
  ok("la foto la ven todos los del proyecto", r.photo && r.got.status === 200 && r.got.headers["content-type"] === "image/png" && /immutable/.test(r.got.headers["cache-control"]), r);
  const old = r.icon;
  await api("set-icon", { ...team, image: png }, me);
  ok("al cambiarla, la anterior se borra", (await photo(me)).icon !== old && (await call(`${URL_}/${old}`)).status === 404 && (db ? +db.ask("SELECT COUNT(*) FROM pictures") : readdirSync(join(dir, "cloud")).filter((f) => f.startsWith("icon-")).length) === 1);
  ok("no sirve para leer otros archivos", (await Promise.all(["../users.json", "..%2fusers.json", "", "x"].map((p) => call(`${URL_}/icons/${p}`)))).every((x) => x.status === 404));
  await api("set-icon", { ...team, image: null }, me);
  ok("al quitarla vuelve la de siempre", !(await photo(me)).photo && inCloud() === CLEAN);
  ok("ni se sube el permiso", (await api("team-role", { ...team, id: person.id, role: "admin" }, guest)).status === 403);
  await api("team-role", { ...team, id: person.id, role: "edit" }, me);
  ok("con permiso de cambiar, bloquea aquí y no en todos", (await api(...edits[0], guest)).status === 200 && (await api("block", { app: "tienda", ip: "7.8.8.9", minutes: 5, all: true }, guest)).status === 403 && (await inviteTo("caro@x.co", "view", other)).status === 403);
  r = await api("audit", { app: "tienda" }, mine);
  ok("la auditoría dice que fue el invitado", r.entries[0].by === beto.email && r.entries[0].target === "7.8.8.8", r.entries[0]);
  await api("block", { app: "tienda", ip: "7.8.8.7", minutes: 5, all: true }, mine);
  ok("lo que puso el dueño en todos no lo quita", (await api("unblock", { app: "tienda", ip: "7.8.8.7" }, guest)).status === 403 && (await api("unblock", { app: "tienda", ip: "7.8.8.8" }, guest)).status === 200);
  const caro = { email: "caro@x.co", password: "clave-de-caro-1" };
  await api("team-role", { ...team, id: person.id, role: "admin" }, me);
  r = await inviteTo(caro.email, "edit", other);
  invite = keyIn(r.letter);
  ok("quien administra invita; sin cuenta, el enlace la crea con ese correo", !(await api("invited", { invite })).known && (await api("signup", { ...caro, email: "otra@x.co", invite })).status === 409 && (await api("signup", { ...caro, invite: "x" })).status === 400);
  const third = { token: (await api("signup", { ...caro, invite })).token };
  ok("y entra", (await api("join", { invite }, third)).agent === id && (await list(third)).length === 1);
  await api("team-remove", { ...team, id: person.id }, me);
  ok("al sacarlo deja de ver ya", (await api("events", { app: "tienda" }, guest)).status === 400 && (await list(other)).every((a) => a.id !== id));
  r = await api("team", team, third);
  await api("team-remove", { ...team, id: r.people.find((p) => p.you).id }, third);
  ok("cada quien se puede salir", (await list(third)).length === 0 && (await api("team", team, me)).people.length === 0);

  // por https: lo de aquí va sin cifrar, y un TLS mal armado solo se ve al usarlo
  const safe = join(dir, "tls.toml");
  writeFileSync(safe, `proxy_listen=""\ncheck_listen=""\ndata_dir="${dir}/tls"\n[cloud]\nurl="https://127.0.0.1:5811"\nkey="${dir}/resend.key"\n`);
  const tls = run(WAF, ["connect", safe]);
  ok("intenta por https sin caerse", (await until(() => tls.said.includes('"level":"error"'))) && tls.exitCode === null, tls.said);
  await stop(tls);

  // nada de lo que protegen queda en el cloud
  ok("el cloud no guarda nada de los proyectos", !/Tienda|7\.1\.1|7\.2\.2|cerrado|script/.test(kept()) && inCloud() === CLEAN);

  // reputación
  const fame = (ips, who = mine) => api("reputation", { app: "tienda", ips }, who);
  r = await fame(["6.6.6.1"]);
  ok("apagada no pregunta ni detiene", r.on === false && !Object.keys(r.ips).length && (await uno.visit("/", "6.6.6.1")).status === 200, r);
  const setRule = (mode, who = mine) => api("set-rule", { app: "tienda", id: "reputation", mode }, who), setAmount = (id, amount) => api("set-amount", { app: "tienda", id, amount }, mine), hers = { ...other, agent: second.id };
  await setRule("deny");
  // el agente abre esa puerta cada 2 s
  await until(async () => (await fame(["6.6.6.9"])).online);
  ok("la primera solicitud ya se decide", (await uno.visit("/", "6.6.6.1")).status === 403 && (await uno.visit("/", "6.6.6.3")).status === 200 && (await uno.visit("/", "7.1.1.20")).status === 200);
  r = await fame(["6.6.6.1", "6.6.6.3", "7.1.1.20", "10.0.0.1"]);
  ok("dice puntaje, listas y vecinas", r.online && r.ips["6.6.6.1"].score === 93 && r.ips["6.6.6.1"].lists.length === 2 && r.ips["6.6.6.1"].neighbors === 1 && r.ips["6.6.6.3"].score === 25 && r.ips["7.1.1.20"].score === 0 && !r.ips["10.0.0.1"], r);
  await setAmount("reputation-deny-reports", 1);
  ok("hacen falta los dos umbrales", (await uno.visit("/", "6.6.6.1")).status === 200);
  await setAmount("reputation-deny-reports", null);
  await setRule("block");
  await uno.visit("/", "6.6.6.2");
  await uno.visit("/", "6.6.6.1");
  r = (await api("blocks", { app: "tienda" }, mine)).blocks.map((b) => b.ip);
  ok("desde un puntaje rechaza y desde otro bloquea", r.includes("6.6.6.1") && !r.includes("6.6.6.2") && (await uno.visit("/", "6.6.6.2")).status === 403, r);
  await uno.visit("/.env", "7.4.4.4");
  await wait(300);
  await setRule("deny", hers);
  r = (await fame(["7.4.4.4"], hers)).ips?.["7.4.4.4"];
  ok("lo que bloquea uno lo sabe otro, sin decir quién", r?.reports === 1 && r.reporters === 1 && r.score === 25 && r.kinds.join() === "probe" && !JSON.stringify(r).includes("ana"), r);
  await uno.visit("/", "7.4.4.5");
  await uno.visit("/.env", "7.4.4.5");
  ok("lo que uno bloquea cambia ya lo que él sabe", await until(async () => (await fame(["7.4.4.5"])).ips["7.4.4.5"]?.reports === 1));
  ok("los umbrales se revisan", (await setAmount("reputation-deny", 101)).status === 400 && (await setAmount("reputation-deny", 0)).status === 400);
  await setRule("off");
  await setRule("off", hers);

  // dónde está el servidor: por la IP con la que se conecta
  {
    const at = async () => (await api("map", { app: "tienda" }, mine)).server.join();
    ok("mapa: sin saber dónde está, en el mar", (await at()) === "20.5,-68", await at());
    await api("set-place", { ip: "127.0.0.1", cc: "US", lat: 39, lon: -77.5 }, other);
    ok("mapa: donde está su IP", (await at()) === "39,-77.5", await at());
    await api("set-place", { ip: "127.0.0.1", cc: null }, other);
  }

  // una red que la base pone en otro país: se corrige una vez, para todos los servidores
  {
    const place = (ip, cc, who = other) => api("set-place", { ip, cc, lat: 4, lon: -73 }, who);
    const enters = async (ip, s = uno) => (await s.visit("/", ip)).status;
    const shut = (list, who) => api("set-app", { id: "tienda", countries: list, countries_only: false }, who);
    for (const who of [mine, hers]) { await shut(["CU"], who); await api("set-rule", { app: "tienda", id: "country", mode: "deny" }, who); }
    ok("país corregido: solo quien revisa", (await place("57.8.1.0/24", "CU", me)).status === 403 && (await api("places", {}, me)).status === 403 && (await place("57.8.1.0/24", "CU", {})).status === 401);
    ok("país corregido: antes entra", (await enters("57.8.1.1")) === 200);
    ok("país corregido: llega a todos los servidores", (await place("57.8.1.0/24", "CU")).status === 200 && !!(await until(async () => (await enters("57.8.1.1")) === 403 && (await enters("57.8.1.1", dos)) === 403)) && (await enters("57.8.2.1")) === 200);
    ok("país corregido: la red más pequeña manda", (await place("57.8.1.1", "CO")).status === 200 && !!(await until(async () => (await enters("57.8.1.1")) === 200)) && (await enters("57.8.1.2")) === 403);
    const refused = [await place("57.0.0.0/8", "CO"), await place("hola", "CO"), await place("57.8.1.9", "co"), await api("set-place", { ip: "57.8.1.9", cc: "CO", lat: 400, lon: 0 }, other)].map((x) => x.status).join();
    ok("país corregido: lo que no sirve se rechaza", refused === "400,400,400,400" && (await api("places", {}, other)).places.map((p) => `${p.ip} ${p.cc}`).join() === "57.8.1.0/24 CU,57.8.1.1 CO", refused);
    await place("57.8.1.0/24", null);
    r = await place("57.8.1.1", null);
    ok("país corregido: se quita", r.places.length === 0 && !!(await until(async () => (await enters("57.8.1.2")) === 200 && (await enters("57.8.1.2", dos)) === 200)));
    // las listas de quien reparte sus IP entre países, que el cloud baja solo
    ok("listas: sin ellas, entra", (await enters("57.9.1.1")) === 200 && (await enters("57.9.1.200", dos)) === 200);
    arrive();
    ok("listas: llegan a todos los servidores", !!(await until(async () => (await enters("57.9.1.1")) === 403 && (await enters("57.9.1.200", dos)) === 403)));
    ok("listas: la red más pequeña manda, y lo de afuera sigue igual", (await enters("57.9.1.7")) === 200 && (await enters("57.9.2.1")) === 200);
    ok("listas: lo corregido a mano manda", (await place("57.9.0.0/16", "CO")).status === 200 && !!(await until(async () => (await enters("57.9.1.1")) === 200)));
    r = await place("57.9.0.0/16", null);
    ok("listas: quien revisa las ve", r.lists.map((l) => `${l.name} ${l.nets} ${l.at > 0}`).join() === "Cloudflare 3 true,Apple 0 false", r.lists);
    ok("listas: quedan guardadas en el servidor, unidas", /"CU"/.test(readFileSync(join(uno.home, "data/areas.json"), "utf8")) && readFileSync(join(uno.home, "data/areas.json"), "utf8").includes("57.9.1.0/24"));
    for (const who of [mine, hers]) { await shut([], who); await api("set-rule", { app: "tienda", id: "country", mode: "off" }, who); }
  }

  // de un honeypot a una regla para todos, si cada quien la acepta
  {
    const T = { agent: id, app: "tienda" };
    const honeypot = (mode) => api("set-rule", { app: "tienda", id: "honeypot", mode }, mine);
    ok("solo revisa quien está en la lista", (await api("lessons", {}, me)).status === 403 && (await api("publish-suggestion", { name: "X", about: "x", about_en: "x", code: "return false" }, me)).status === 403 && (await api("me", {}, me)).reviewer === false && (await api("me", {}, other)).reviewer === true);
    await honeypot("block");
    await uno.visit("/.env", "7.8.8.8");
    await uno.visit("/raro/aparato.cgi?cmd=reiniciar-todo", "7.8.8.8");
    const visit = (await api("honeypot", { app: "tienda" }, mine)).visits[0];
    const odd = (await api("honeypot-visit", { app: "tienda", id: visit.id }, mine)).requests.at(-1);
    const code = "return request.path === '/raro/aparato.cgi' && request.query.cmd ? ban('aparato') : null";
    ok("de una visita sale una regla", !!(await api("set-custom", { app: "tienda", name: "Mía", code, conditions: null, mode: "monitor", from: { visit: visit.id, at: odd.at } }, mine)).id);
    r = await until(async () => { const l = await api("lessons", {}, other); return l.lessons?.some((h) => h.codes.length) && l; });
    const heard = r?.lessons?.find((h) => h.codes.length);
    ok("el cloud la aprende sin saber de quién", heard?.lesson.path === "/raro/aparato.cgi" && heard.codes[0] === code && heard.accounts === 1 && !/7\.8\.8|a\.co|ana@|tienda/i.test(JSON.stringify(r)), r);
    ok("un código dañado no se publica", !!(await api("publish-suggestion", { name: "X", about: "x", about_en: "x", code: "return (" }, other)).fault);
    ok("se publica", !!(await api("publish-suggestion", { id: heard.id, name: "Aparatos raros", about: "Detiene aparatos", about_en: "Stops devices", code }, other)).id);
    ok("sale de lo que falta por revisar", !(await api("lessons", {}, other)).lessons.some((h) => h.id === heard.id));
    const waiting = async () => (await api("suggestions", T, me)).suggestions;
    const [one] = await waiting(), custom = async () => (await api("rules", { app: "tienda" }, mine)).custom;
    ok("le sale al dueño, y nada cambia en su servidor", one?.name === "Aparatos raros" && !(await custom()).some((c) => c.name === one.name));
    ok("a otro no", (await api("suggestions", T, other)).status === 400 && (await api("accept-suggestion", { ...T, id: one.id }, other)).status === 400);
    ok("al aceptarla llega, en prueba", !!(await api("accept-suggestion", { ...T, id: one.id }, me)).id && (await custom()).find((c) => c.name === one.name)?.mode === "monitor" && !(await waiting()).length);
    const hers = { agent: second.id, app: "tienda" };
    ok("en el otro servidor se descarta, y no vuelve", (await api("suggestions", hers, other)).suggestions.length === 1 && (await api("dismiss-suggestion", { ...hers, id: one.id }, other)).status === 200 && !(await api("suggestions", hers, other)).suggestions.length);
    r = (await api("lessons", {}, other)).suggestions[0];
    ok("quien revisa ve cuántos", r.accepted === 1 && r.dismissed === 1, r);
    ok("el cloud no guarda de quién era", !/7\.8\.8|ana@|a\.co/.test((db ? db.dump("lessons", "suggestions", "choices") : readFileSync(join(dir, "cloud/lessons.json"), "utf8"))));
    await setRule("deny");
    const ill = await until(async () => { const v = await uno.visit("/", "6.6.6.1"); return v.status === 200 && v; });
    ok("a quien se rechaza por su fama también le contesta el honeypot", ill?.text.includes("/admin/login") && /Disallow: \/backup/.test((await uno.visit("/robots.txt", "6.6.6.1")).text) && (await api("honeypot", { app: "tienda" }, mine)).visits.some((v) => v.ip === "6.6.6.1" && v.why === "reputation" && v.hostile), ill);
    ok("y a una persona en esa IP, que no responde", (await call("http://127.0.0.1:5820/", { ip: "6.6.6.1", headers: { host: "a.co", "sec-fetch-mode": "navigate" } })).status === 503);
    ok("con buena fama se entra igual", (await uno.visit("/", "7.1.1.20")).status === 200 && !(await uno.visit("/", "7.1.1.20")).text.includes("/admin/login"));
    await setRule("off");
    await honeypot("off");
  }

  // la misma llave en otro servidor, y otra llave
  const copy = dos.connect(key);
  ok("la llave de uno no sirve en otro a la vez", await until(() => copy.said.includes("otro servidor")), copy.said);
  await stop(copy);
  key = (await api("new-key", { id }, me)).key;
  ok("al cambiar la llave, la vieja sale", (await online(false)) && (await until(() => line.said.includes("llave no sirve"))), line.said);
  await stop(line);
  line = uno.connect(key);
  ok("con la nueva vuelve", await online(true));

  // chats
  const chat = (kind, key) => api("add-chat", { kind, key }, me);
  const names = async () => (await api("chats", {}, me)).chats;
  ok("solo a los tres servicios", (await chat("slack", "https://127.0.0.1/services/a/b/c")).status === 400 && (await chat("discord", "https://discord.com.x.co/api/webhooks/1/a")).status === 400 && (await chat("telegram", "hola")).status === 400 && (await chat("correo", "x")).status === 400 && !said.length);
  ok("Telegram: primero hay que escribirle al bot", (await chat("telegram", "12:Secreta")).error?.includes("Escríbele"));
  chatted = true;
  ok("se conectan y llega la prueba", (await chat("telegram", "12:Secreta")).status === 200 && (await chat("slack", "https://hooks.slack.com/services/T/B/Secreta")).status === 200 && (await chat("discord", "https://discord.com/api/webhooks/9/Secreta")).status === 200 && said.length === 3 && said[0].chat_id === -55, said);
  const listed = await names();
  ok("se ven sin su llave", listed.length === 3 && listed[0].name === "Guardia" && !JSON.stringify(listed).includes("Secreta"), listed);
  ok("los de otra cuenta no", (await api("chats", {}, other)).chats.length === 0);
  said.length = 0;
  broken = true;

  // avisos
  await api("set-alerts", { on: true, all: false, off: [] }, mine);
  const at = { agent: id, app: "tienda" }, mailsOf = async () => (await api("alert-mails", at, me)).mails;
  const linkIn = (l) => l.text.match(/\/app\/aviso\/(\w+)/)[1];
  ok("otro correo para los avisos: solo el dueño, bien escrito y de un proyecto que exista", (await api("add-alert-mail", { ...at, email: "x@x.co" }, other)).status === 403 && (await api("alert-mails", at, other)).status === 403 && (await api("add-alert-mail", { ...at, email: "x" }, me)).status === 400 && (await api("add-alert-mail", { ...at, app: "nada", email: "x@x.co" }, me)).status === 400 && (await api("add-alert-mail", { ...at, email: ana.email }, me)).status === 409);
  for (const email of ["guardia@x.co", "callado@x.co"]) await api("add-alert-mail", { ...at, email }, me);
  const invite2 = linkIn(await letterTo("guardia@x.co"));
  r = await mailsOf();
  ok("le llega un enlace, y el panel no lo da", r.length === 2 && r.every((m) => !m.on) && !JSON.stringify(r).includes(invite2), r);
  ok("el enlace dice de qué es, sin cuenta", await api("alert-mail", { invite: invite2 }).then((m) => m.project === "Tienda uno" && m.email === "guardia@x.co" && !m.on));
  ok("lo acepta", (await api("alert-mail-on", { invite: invite2 })).status === 200 && (await api("alert-mail-on", { invite: "otro" })).status === 400 && (await mailsOf()).find((m) => m.email === "guardia@x.co").on);
  const before = letters.length;
  await uno.visit("/?q=%27%20union%20select%20password%20from%20users--", "7.3.3.3");
  const letter = await until(() => letters.slice(before).find((l) => l.to[0] === ana.email), 15_000);
  ok("el aviso llega al correo de la cuenta: qué tan grave, de dónde y sin lo que mandaron", letter && letter.key === "Bearer re_prueba" && letter.text.includes("Tienda uno") && letter.text.includes(`${URL_}/app/${id}/tienda/ataques?q=7.3.3.3`) && /^(Grave|Detenido|Para revisar): Inyección SQL en Tienda uno$/.test(letter.subject) && letter.text.includes("GET /\n") && !letter.text.includes("union"), letter);
  await wait(6000);
  const copy2 = letters.slice(before).filter((l) => l.to[0] === "guardia@x.co");
  ok("también al que aceptó, con cómo dejarlos; al que no, nada", copy2.length === 1 && copy2[0].text.includes("7.3.3.3") && linkIn(copy2[0]) === invite2 && copy2[0].headers["List-Unsubscribe"].includes(invite2) && !letters.slice(before).some((l) => l.to[0] === "callado@x.co"), copy2);
  ok("deja de recibirlos desde ahí, y el dueño quita al otro", (await api("alert-mail-off", { invite: invite2 })).status === 200 && (await api("remove-alert-mail", { ...at, id: (await mailsOf())[0].id }, me)).status === 200 && !(await mailsOf()).length && (await api("alert-mail", { invite: invite2 })).status === 400);
  ok("una sola vez, y queda anotado", letters.length === before + 2 && !readdirSync(join(uno.home, "data/outbox")).length && (await api("alerts", {}, mine)).last?.error === null, letters.length - before);
  ok("también a los chats", said.length === 3 && said.every((s) => { const t = s.text ?? s.content; return t.includes("Tienda uno") && t.includes("7.3.3.3") && !t.includes("union"); }) && said.some((s) => s.allowed_mentions?.parse.length === 0), said);
  ok("y se ve cuál no llegó", (await names()).map((c) => c.failed).join() === "false,false,true", await names());
  for (const c of await names()) await api("remove-chat", { id: c.id }, me);
  ok("se quitan", !(await names()).length);
  ok("correo de prueba", (await api("test-alert", {}, me)).status === 200 && letters.at(-1).subject.includes("prueba"));

  // se apagan
  await stop(line);
  ok("apagado se nota ya", await online(false), await list());
  ok("y el WAF sigue protegiendo", (await uno.visit("/", "7.1.1.2")).status === 403);
  line = uno.connect(key);
  await online(true);
  await stop(uno.waf);
  ok("conectado, pero con el WAF apagado", (await api("events", { app: "tienda" }, mine)).status === 503);
  await stop(cloud);
  cloud = startCloud();
  ok("si se reinicia el cloud, los agentes vuelven solos y las sesiones siguen", await online(true, other), his.said);

  // MFA
  const account = async (action, data = {}) => api(action, { password: ana.password, ...data }, me);
  ok("lo delicado pide la clave", (await account("mfa-start", { password: "mala" })).status === 400);
  const { secret, qr, size } = await account("mfa-start");
  ok("el QR y el secreto", secret.length === 32 && qr.startsWith("M") && size > 20);
  ok("sin confirmar no se exige", !!(await api("login", ana)).token);
  const hook = { app: "tienda", code: "export function onRequest(r) { if (r.path === '/contar') return respond(200, String(memory.ip.add('n', 1, 60).total)) }", on: true };
  ok("el código no se cambia sin segundo factor", /dos pasos/.test((await api("set-code", hook, { ...me, agent: id })).error));
  ok("código malo no lo activa", (await account("mfa-on", { code: "000" })).status === 400);
  const { backup } = await account("mfa-on", { code: totp(secret) });
  ok("al activarlo da los de respaldo", backup?.length === 10);
  r = await api("login", ana);
  ok("entrar exige el código", r.status === 200 && r.mfa && !r.token, r);
  ok("con uno malo no", (await api("login", { ...ana, second: "123" })).status === 400);
  ok("con el de la app sí, y con uno de respaldo una vez", !!(await api("login", { ...ana, second: totp(secret, 1) })).token && !!(await api("login", { ...ana, second: backup[0] })).token && (await api("login", { ...ana, second: backup[0] })).status === 400);
  await api("forgot", { email: ana.email });
  const reset = { ...ana, password: "clave-nueva-de-ana", code: codeIn(await until(() => letters.findLast((l) => l.to[0] === ana.email && l.text.includes("cambiar tu contraseña")))) };
  ok("cambiar la clave por correo no salta el MFA", (await api("reset", reset)).mfa === true);
  me = { token: (await api("reset", { ...reset, second: backup[1] })).token };
  uno.waf = run(WAF, [join(uno.home, "waf.toml")]);
  {
    const own = { ...me, agent: id };
    ok("con segundo factor sí", (await until(async () => (await api("set-code", hook, own)).status === 200)) && (await api("code", { app: "tienda" }, own)).code.on === true);
    ok("y corre", (await uno.visit("/contar", "7.1.1.50")).text === "1" && (await uno.visit("/contar", "7.1.1.50")).text === "2");
    ok("un secreto no se pone desde el cloud", (await api("set-secret", { app: "tienda", name: "X", value: "y" }, own)).status === 400);
    r = await api("memory", { app: "tienda", q: "7.1.1.50" }, own);
    ok("lo que recuerda, y olvidarlo", r.owners?.[0].items[0].value === 2 && (await api("forget", { app: "tienda", owner: "ip 7.1.1.50" }, own)).gone === 1 && (await uno.visit("/contar", "7.1.1.50")).text === "1", r);
  }
  ok("con los dos sí, y cierra lo demás", !!me.token && (await api("me", {}, mine)).status === 401);
  ana.password = reset.password;
  r = await api("me", {}, me);
  ok("la cuenta", r.email === ana.email && r.mfa === 8 && r.sessions.length === 1 && r.sessions[0].this && r.sessions[0].ip === "9.1.1.1", r);
  const far = (await api("login", { ...ana, second: totp(secret, 2) })).token ?? (await api("login", { ...ana, second: backup[3] })).token;
  const open = (await api("me", {}, me)).sessions;
  const away = open.find((s) => !s.this)?.id;
  await api("close-session", { session: away }, other);
  ok("otra cuenta no puede cerrar una sesión ajena", !!away && (await api("me", {}, { token: far })).status === 200, open);
  ok("cerrar una sesión a distancia la saca, y no toca esta", (await api("close-session", { session: away }, me)).status === 200 && (await api("me", {}, { token: far })).status === 401 && (await api("me", {}, me)).sessions.length === 1);
  ok("quitar el MFA pide un código", (await account("mfa-off", { code: "" })).status === 400 && (await account("mfa-off", { code: backup[2] })).status === 200 && !!(await api("login", ana)).token);

  // límites y borrar
  await api("add-agent", { name: "Dos" }, me);
  ok("tope de agentes", (await api("add-agent", { name: "Tres" }, me)).status === 409);
  const tries = [];
  for (let i = 0; i < 12; i++) tries.push((await api("login", { ...beto, password: "mala" }, { ip: "9.3.3.3" })).status);
  ok("claves malas frenan la IP", tries[0] === 401 && tries.at(-1) === 429, tries);
  ok("borrar la cuenta saca a sus agentes", (await account("remove-me")).status === 200 && (await api("me", {}, me)).status === 401 && !kept().includes(ana.email) && (await until(() => /llave no sirve/.test(line.said))));
  ok("y no toca a los demás", (await list(other))[0].online);
} finally {
  running.forEach((c) => c.kill("SIGKILL"));
  db?.stop();
  for (const s of [resend, app]) (s.closeAllConnections(), s.close());
}
console.log(failed ? `${failed} fallas` : "todo bien");
process.exit(failed ? 1 : 0);
