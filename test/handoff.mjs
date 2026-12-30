// Pasarle los puertos a otro proceso sin cortarle a nadie y sin respaldo en nginx: node test/handoff.mjs <waf>
import { execFile, spawn } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.title = "garita-test-handoff";
const WAF = process.argv[2];
const dir = mkdtempSync(join(tmpdir(), "handoff-"));
const config = join(dir, "waf.toml"), bin = join(dir, "bin"), called = join(dir, "systemctl.log");
const write = (name, more = "") => writeFileSync(config, `proxy_listen="127.0.0.1:5890"\ncheck_listen="127.0.0.1:5891"\ndata_dir="${dir}/data"\nlists="${dir}"\n[[apps]]\nid="uno"\nname="${name}"\nhosts=["uno.co"${more}]\nupstream="127.0.0.1:5892"\n[apps.identity]\npath="/quien"\ntoken=["bearer"]\n`);
write("Primero");
mkdirSync(bin);
writeFileSync(join(bin, "systemctl"), `#!/bin/sh\necho "$@" >> ${called}\n`);
writeFileSync(join(bin, "nginx"), "#!/bin/sh\nexit 1\n");
for (const name of ["systemctl", "nginx"]) chmodSync(join(bin, name), 0o755);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const ok = (name, good, got) => (good ? console.log(`ok   ${name}`) : (failed++, console.log(`FALLA ${name}`, got ?? "")));

const app = http.createServer(async (req, res) => {
  if (req.url === "/larga") {
    for (let i = 0; i < 15; i++) (res.write(`${i}\n`), await wait(200));
    return res.end();
  }
  if (req.url === "/quien") return res.writeHead(200, { "content-type": "application/json" }).end('{"found":true,"userId":1}');
  if (req.url === "/pago") await wait(2500);
  let size = 0;
  for await (const part of req) size += part.length;
  res.end(String(size));
});
app.on("upgrade", (_, socket) => {
  socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
  socket.on("data", (d) => socket.write(d)).on("end", () => socket.end()).on("error", () => {});
});
app.listen(5892, "127.0.0.1");

let turn = 0;
const panel = (action, body) =>
  new Promise((done, fail) => {
    const headers = { host: "waf", "x-by": "prueba", "x-via": "cli", "x-client": "127.0.0.1" };
    http.request({ socketPath: join(dir, "data/panel.sock"), path: `/${action}`, method: "POST", headers }, (res) => (res.resume(), done(res.statusCode))).on("error", fail).end(JSON.stringify({ app: "uno", ...body }));
  });
const once = (path, { body, token, host = "uno.co", ip = `7.0.0.${1 + (turn++ % 50)}` } = {}) =>
  new Promise((resolve, reject) => {
    const headers = { host, "x-real-ip": ip, ...(token && { authorization: `Bearer ${token}` }), ...(body && { "content-type": "text/plain", "content-length": body.length }) };
    const req = http.request({ host: "127.0.0.1", port: 5890, path, method: body ? "POST" : "GET", agent: false, headers }, async (res) => {
      let text = "";
      try {
        for await (const part of res) text += part;
        resolve({ status: res.statusCode, text });
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject).end(body);
  });
const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` };
delete env.INVOCATION_ID;
const cli = (...args) => {
  const child = spawn(WAF, [...args, "--config", config], { env });
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  child.stderr.on("data", (d) => (out += d));
  return new Promise((r) => child.on("exit", (code) => r({ code, out })));
};

// como lo deja el instalador: `waf` y, al lado, `garita`
const installed = join(bin, "waf");
copyFileSync(WAF, installed);
symlinkSync("waf", join(bin, "garita"));
const named = (pid) => new Promise((r) => execFile("ps", ["-o", "args=", "-p", String(pid)], (_, out) => r(out.trim())));
const first = spawn(installed, [config], { env, stdio: ["ignore", "pipe", "ignore"] });
let heard = "";
first.stdout.on("data", (d) => (heard += d));
const ready = () => heard.split("waf listo").length - 1;
let load = true, count = 0, slowest = 0;
const bad = [];
// cada proceso es hijo del anterior: se paran por el puerto
const pids = async () => {
  const lsof = spawn("lsof", ["-t", "-a", "-iTCP:5890", "-sTCP:LISTEN"]);
  let out = "";
  lsof.stdout.on("data", (d) => (out += d));
  await new Promise((r) => lsof.on("exit", r));
  return out.trim().split("\n").filter(Boolean).map(Number);
};
try {
  for (let i = 0; i < 100 && !ready(); i++) await wait(50);
  const workers = Array.from({ length: 12 }, async (_, n) => {
    const body = "x".repeat(20_000);
    while (load) {
      const from = Date.now();
      try {
        const r = await once("/", { body: n % 2 ? body : undefined });
        if (r.status !== 200 || r.text !== (n % 2 ? "20000" : "0")) bad.push(r);
      } catch (e) {
        bad.push(e.code ?? String(e));
      }
      count++;
      slowest = Math.max(slowest, Date.now() - from);
      await wait(5);
    }
  });
  await cli("block", "31.0.0.1", "--app", "uno");
  ok("un bloqueo de antes", (await once("/", { ip: "31.0.0.1" })).status === 403);

  const socket = net.connect(5890, "127.0.0.1");
  let echo = "";
  socket.on("data", (d) => (echo += d)).on("error", () => {});
  socket.write("GET /ws HTTP/1.1\r\nHost: uno.co\r\nX-Real-IP: 7.0.0.2\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
  const long = once("/larga");
  const settings = { limit: null, access: "all", off: false, groups: [], mode: null, body: null, skip: [], single: true };
  await panel("set-route", { route: "POST /pago", settings });
  await panel("set-rule", { id: "account-race", mode: "deny" });
  const paying = once("/pago", { body: "1", token: "ana" });
  await wait(300);
  const before = await pids();
  write("Segundo", ',"dos.co"');
  let r = await cli("restart");
  ok("reinicia sin systemctl", r.code === 0 && /sin cortarle/.test(r.out) && !existsSync(called), r);
  const after = await pids();
  ok("en ps se llama garita, el primero y el que sigue", (await Promise.all([first.pid, after[0]].map(named))).every((n) => n === `${join(bin, "garita")} ${config}`), await named(after[0]));
  ok("recibe otro proceso, y solo él", ready() === 2 && after.length === 1 && after[0] !== before[0], { before, after });
  r = await once("/pago", { body: "1", token: "ana" });
  ok("lo que está en curso con el de antes no deja entrar otra", r.status === 429, r.status);
  ok("y termina bien", (await paying).status === 200);
  r = await once("/", { host: "dos.co" });
  ok("con la configuración nueva", r.status === 200, r);
  ok("sabe a quién se bloqueó", (await once("/", { ip: "31.0.0.1" })).status === 403);
  socket.write("sigo");
  await wait(200);
  ok("el WebSocket sigue con el de antes", echo.endsWith("sigo"), echo);
  ok("la respuesta larga llega entera", (await long).text.split("\n").length === 16);
  ok("el de antes espera al WebSocket", first.exitCode === null);
  await cli("block", "31.0.0.2", "--app", "uno");
  socket.end();
  for (let i = 0; i < 40 && first.exitCode === null; i++) await wait(100);
  ok("y se va cuando no le queda nada", first.exitCode === 0, first.exitCode);
  ok("sin pisar lo que guardó el nuevo", (await cli("blocks")).out.includes("31.0.0.2"));

  r = await cli("restart");
  ok("otra vez, desde el nuevo", r.code === 0 && ready() === 3, r);
  ok("lo de después también quedó", (await once("/", { ip: "31.0.0.2" })).status === 403);

  // la revisa el CLI: aquí falla algo que solo se ve al arrancar
  const good = readFileSync(config, "utf8"), serving = await pids();
  writeFileSync(config, good.replace("127.0.0.1:5891", "203.0.113.1:5891"));
  r = await cli("restart");
  ok("si el nuevo no arranca, lo dice", r.code === 1 && /sigue el de antes/.test(r.out) && !(existsSync(called) && readFileSync(called, "utf8").includes("restart")), r);
  ok("y sigue el de antes", (await once("/")).status === 200 && (await pids())[0] === serving[0]);
  writeFileSync(config, good);
  r = await cli("restart");
  ok("arreglado, ya se puede", r.code === 0 && ready() === 4, r);

  await wait(300);
  load = false;
  await Promise.all(workers);
  ok(`ninguna de ${count} solicitudes se perdió; la más demorada, ${slowest} ms`, !bad.length && count > 500, JSON.stringify(bad.slice(0, 5)) + bad.length);
} finally {
  load = false;
  for (const pid of await pids()) process.kill(pid, "SIGKILL");
  first.kill("SIGKILL");
  app.closeAllConnections();
  app.close();
  await wait(200);
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `${failed} fallas` : "todo bien");
process.exit(failed ? 1 : 0);
