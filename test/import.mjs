// Traer de otro WAF los bloqueos y la confianza: node test/import.mjs <waf>
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.title = "garita-test-import";
const WAF = process.argv[2];
const dir = mkdtempSync(join(tmpdir(), "import-"));
const config = join(dir, "waf.toml"), file = join(dir, "lista.json");
writeFileSync(config, `proxy_listen="127.0.0.1:5990"\ncheck_listen="127.0.0.1:5991"\ndata_dir="${dir}/data"\nlists="${dir}"\n
[[apps]]\nid="uno"\nname="Uno"\nhosts=["uno.co"]\nupstream="127.0.0.1:5992"\n[apps.identity]\npath="/quien"\ntoken=["bearer"]\n
[[apps]]\nid="dos"\nname="Dos"\nhosts=["dos.co"]\nupstream="127.0.0.1:5992"\n`);
let failed = 0;
const ok = (name, good, got) => (good ? console.log(`ok   ${name}`) : (failed++, console.log(`FALLA ${name}`, got ?? "")));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

// la sesión `t7` es del cliente 7
const app = http.createServer(async (req, res) => {
  let text = "";
  for await (const part of req) text += part;
  if (req.url !== "/quien") return res.end("app");
  const id = JSON.parse(text).token.slice(1);
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify({ found: true, userId: `u${id}`, customerId: id }));
}).listen(5992, "127.0.0.1");
const get = (ip, { host = "uno.co", token, path = "/" } = {}) =>
  new Promise((resolve, reject) => {
    const headers = { host, "x-real-ip": ip, ...(token && { authorization: `Bearer ${token}` }) };
    http.get({ host: "127.0.0.1", port: 5990, path, agent: false, headers }, (res) => (res.resume(), resolve(res.statusCode))).on("error", reject);
  });
const cli = (...args) => {
  const child = spawn(WAF, [...args, "--config", config]);
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  child.stderr.on("data", (d) => (out += d));
  return new Promise((r) => child.on("exit", (code) => r({ code, out })));
};
const bring = (list) => (writeFileSync(file, JSON.stringify(list)), cli("import", "uno", file));
const attack = "/?q=1%20union%20select%20password%20from%20users";

let waf;
const start = async () => {
  waf = spawn(WAF, [config], { stdio: "ignore" });
  for (let i = 0; i < 100; i++) {
    if (await get("9.9.9.9").catch(() => 0)) return;
    await wait(50);
  }
};
const stop = () => new Promise((r) => (waf.on("exit", r), waf.kill("SIGTERM")));
try {
  await start();
  const day = 24 * 3600e3, now = Date.now();
  await cli("trust", "41.0.0.9", "mia", "--app", "uno");
  await cli("block", "41.0.0.8", "forever", "--app", "uno");
  const list = {
    blocks: [
      { ip: "41.0.0.1", kind: "sqli", note: "de antes", at: now - 90 * day, until: null },
      { ip: "41.0.0.2", kind: "flood", at: now - day, until: now + 6000 },
      { ip: "41.0.0.3", kind: "flood", until: now - 1 },
      { ip: "41.0.0.9", kind: "algo raro" },
      { ip: "41.1.0.0/16", kind: "manual" },
    ],
    trusted: [{ ip: "41.0.0.4", note: "oficina" }, { ip: "41.0.0.8" }],
    accounts: [{ by: "customer", id: "7", note: "fraude", until: null }],
    trusted_accounts: [{ by: "customer", id: "8", name: "Ocho" }],
  };
  let r = await bring({ ...list, blocks: [...list.blocks, { ip: "41.0.0.300" }] });
  ok("con un dato malo no entra ninguno", r.code === 1 && /41\.0\.0\.300/.test(r.out) && (await get("41.0.0.1")) === 200, r);
  r = await bring(list);
  ok("dice cuántos trajo", r.code === 0 && /3 IP y 1 cuentas\nDe confianza: 1 IP y 1 cuentas\nYa estaban: 0\. Vencidos: 1/.test(r.out), r);
  ok("lo que ya se decidió aquí manda", /41\.0\.0\.9 es de confianza/.test(r.out) && /41\.0\.0\.8 está bloqueada/.test(r.out), r);
  const shut = [await get("41.0.0.1"), await get("41.0.0.2"), await get("41.1.2.3")];
  ok("las IP y los rangos no entran", shut.join() === "403,429,403", shut);
  ok("lo vencido entra", (await get("41.0.0.3")) === 200);
  ok("solo en ese proyecto", (await get("41.0.0.1", { host: "dos.co" })) === 200);
  ok("la de confianza no se revisa", (await get("41.0.0.4", { path: attack })) === 200 && (await get("41.0.0.3", { path: attack })) === 403);
  ok("la cuenta no entra desde ninguna IP", (await get("42.0.0.1", { token: "t7" })) === 403 && (await get("42.0.0.2", { token: "t7" })) === 403);
  ok("ni arrastra a la IP", (await get("42.0.0.1")) === 200);
  const blocks = JSON.parse((await cli("blocks", "--json", "--app", "uno")).out);
  const old = blocks.find((b) => b.ip === "41.0.0.1");
  ok("conserva desde cuándo y por qué", old?.at === now - 90 * day && old.kind === "sqli" && old.until === null, old);
  r = await bring(list);
  ok("repetirlo no cambia nada", r.code === 0 && /Bloqueos: 0 IP y 0 cuentas/.test(r.out) && /Ya estaban: 6/.test(r.out), r);
  await wait(Math.max(0, now + 6200 - Date.now()));
  ok("vence cuando iba a vencer", (await get("41.0.0.2")) === 200);
  await stop();
  await start();
  ok("sobrevive a un reinicio", (await get("41.0.0.1")) === 403 && (await get("42.0.0.3", { token: "t7" })) === 403);
} finally {
  waf.kill("SIGKILL");
  app.closeAllConnections();
  app.close();
  await wait(100);
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `${failed} fallas` : "todo bien");
process.exit(failed ? 1 : 0);
