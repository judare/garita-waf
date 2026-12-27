// Reiniciar sin cortarle a nadie, con solicitudes todo el tiempo: node test/drain.mjs <waf>
// Lo de adelante hace lo que nginx: prueba el WAF y, si no recibe, va directo a la app.
import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const WAF = process.argv[2];
const dir = mkdtempSync(join(tmpdir(), "drain-"));
const config = join(dir, "waf.toml"), bin = join(dir, "bin");
writeFileSync(config, `proxy_listen="127.0.0.1:5880"\ncheck_listen="127.0.0.1:5881"\ndata_dir="${dir}/data"\nlists="${dir}"\n[[apps]]\nid="uno"\nname="uno"\nhosts=["uno.co"]\nupstream="127.0.0.1:5882"\n`);
mkdirSync(bin);
const nginx = (backup) => {
  writeFileSync(join(bin, "nginx"), `#!/bin/sh\ncat <<'X'\nupstream waf_uno {\n server 127.0.0.1:5880 max_fails=1;\n server 127.0.0.1:5882${backup ? " backup" : ""};\n}\nX\n`);
  chmodSync(join(bin, "nginx"), 0o755);
};
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const ok = (name, good, got) => (good ? console.log(`ok   ${name}`) : (failed++, console.log(`FALLA ${name}`, got ?? "")));

const app = http.createServer(async (req, res) => {
  if (req.url === "/larga") {
    for (let i = 0; i < 10; i++) (res.write(`${i}\n`), await wait(200));
    return res.end();
  }
  let size = 0;
  for await (const part of req) size += part.length;
  res.end(String(size));
});
app.on("upgrade", (_, socket) => {
  socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
  socket.on("data", (d) => socket.write(d)).on("end", () => socket.end()).on("error", () => {});
});
app.listen(5882, "127.0.0.1");

// de varias IP: desde una sola, un WAF rápido llega al máximo por minuto
let turn = 0;
const once = (port, path, body) =>
  new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path, method: body ? "POST" : "GET", agent: false, headers: { host: "uno.co", "x-real-ip": `7.0.0.${1 + (turn++ % 50)}`, ...(body && { "content-type": "text/plain", "content-length": body.length }) } }, async (res) => {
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
const seen = { waf: 0, direct: 0, bad: [] };
const visit = async (path, body) => {
  try {
    const r = await once(5880, path, body);
    seen.waf++;
    return r;
  } catch (e) {
    // solo esto lo repite nginx siempre: con lo demás un POST se pierde
    if (e.code !== "ECONNREFUSED") throw e;
    seen.direct++;
    return once(5882, path, body);
  }
};
const cli = (...args) => {
  const child = spawn(WAF, [...args, "--config", config], { env: { ...process.env, PATH: `${bin}:${process.env.PATH}` } });
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  child.stderr.on("data", (d) => (out += d));
  return { child, out: () => out, done: new Promise((r) => child.on("exit", (code) => r({ code, out }))) };
};
const accepts = () => once(5880, "/").then(() => true, () => false);

const waf = spawn(WAF, [config], { stdio: ["ignore", "ignore", "inherit"] });
let load = true;
try {
  for (let i = 0; i < 100 && !(await accepts()); i++) await wait(50);
  const workers = Array.from({ length: 12 }, async (_, n) => {
    const body = "x".repeat(20_000);
    while (load) {
      try {
        const r = await visit("/", n % 2 ? body : undefined);
        if (r.status !== 200 || r.text !== (n % 2 ? "20000" : "0")) seen.bad.push(r);
      } catch (e) {
        seen.bad.push(e.code ?? String(e));
      }
      await wait(5);
    }
  });

  nginx(false);
  let r = await cli("drain").done;
  ok("sin respaldo en nginx no deja de recibir", r.code === 0 && /sin esperar: .*respaldo/.test(r.out) && (await accepts()), r);
  nginx(true);
  r = await cli("drain", "--wait", "0").done;
  ok("--wait 0", r.code === 0 && !r.out && (await accepts()), r);
  r = await cli("drain", "--wait", "mucho").done;
  ok("un --wait mal escrito", r.code === 1 && /No se entiende/.test(r.out), r);

  const socket = net.connect(5880, "127.0.0.1");
  let heard = "";
  socket.on("data", (d) => (heard += d)).on("error", () => {});
  socket.write("GET /ws HTTP/1.1\r\nHost: uno.co\r\nX-Real-IP: 7.0.0.2\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
  const long = once(5880, "/larga");
  await wait(300);
  let drain = cli("drain", "--wait", "30s");
  await wait(500);
  ok("deja de recibir", !(await accepts()));
  socket.write("sigo");
  await wait(150);
  ok("el WebSocket sigue vivo", heard.includes("101") && heard.endsWith("sigo"), heard);
  ok("y lo espera", drain.child.exitCode === null && /1 WebSocket/.test(drain.out()), drain.out());
  ok("la respuesta larga llega entera", (await long).text.split("\n").length === 11);
  ok("todavía espera al WebSocket", drain.child.exitCode === null);
  socket.end();
  r = await drain.done;
  ok("sin nada abierto, termina", r.code === 0 && /Nada abierto/.test(r.out), r);

  for (let i = 0; i < 60 && !(await accepts()); i++) await wait(250);
  ok("si no lo reinician, vuelve a recibir solo", await accepts());

  const other = net.connect(5880, "127.0.0.1").on("error", () => {});
  other.write("GET /ws HTTP/1.1\r\nHost: uno.co\r\nX-Real-IP: 7.0.0.2\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
  await wait(200);
  r = await cli("drain", "--wait", "1s").done;
  ok("se cansa de esperar", r.code === 0 && /Pasó el tiempo/.test(r.out), r);
  other.destroy();
  waf.kill("SIGTERM");
  await new Promise((r) => (waf.exitCode !== null ? r() : waf.on("exit", r)));
  await wait(300);
  load = false;
  await Promise.all(workers);
  ok(`ninguna solicitud se perdió: ${seen.waf} por el WAF, ${seen.direct} directo`, !seen.bad.length && seen.waf > 100 && seen.direct > 100, JSON.stringify(seen.bad.slice(0, 5)) + seen.bad.length);
} finally {
  load = false;
  waf.kill("SIGKILL");
  app.closeAllConnections();
  app.close();
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `${failed} fallas` : "todo bien");
process.exit(failed ? 1 : 0);
