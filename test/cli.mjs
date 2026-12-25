// `garita …` contra un WAF de verdad, sin cloud: node test/cli.mjs <waf>
import { execFile, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const WAF = process.argv[2];
const dir = mkdtempSync(join(tmpdir(), "cli-"));
const config = join(dir, "waf.toml");
const project = (id) => `[[apps]]\nid="${id}"\nname="${id}"\nhosts=["${id}.co"]\nupstream="127.0.0.1:5872"\n`;
writeFileSync(config, `proxy_listen="127.0.0.1:5870"\ncheck_listen="127.0.0.1:5871"\ndata_dir="${dir}/data"\nlists="${dir}"\n${project("uno")}${project("dos")}`);
const app = http.createServer((_, res) => res.end("hola")).listen(5872, "127.0.0.1");
let failed = 0;
const ok = (name, good, got) => (good ? console.log(`ok   ${name}`) : (failed++, console.log(`FALLA ${name}`, got ?? "")));
const garita = (...args) => new Promise((r) => execFile(WAF, [...args, "--config", config], (e, out, err) => r({ code: e ? e.code : 0, out, err })));
const visit = (id, ip, path = "/") => new Promise((r) => http.get({ port: 5870, host: "127.0.0.1", path, headers: { host: `${id}.co`, "x-real-ip": ip } }, (res) => (res.resume(), r(res.statusCode))).on("error", () => r(0)));
const json = async (...args) => JSON.parse((await garita(...args, "--json")).out);

let r = await garita("status");
ok("apagado, lo dice", r.code === 1 && /no contesta/.test(r.err), r);
const waf = spawn(WAF, [config], { stdio: ["ignore", "ignore", "inherit"] });
try {
  for (let i = 0; i < 100 && (await visit("uno", "7.0.0.9")) !== 200; i++) await new Promise((r) => setTimeout(r, 50));
  r = await garita("status");
  ok("status, sin cloud", r.code === 0 && /sin panel/.test(r.out) && /\nuno +block/.test(r.out) && /\ndos +block/.test(r.out), r);

  r = await garita("block", "7.0.0.1");
  ok("block en todos", r.code === 0 && (await visit("uno", "7.0.0.1")) === 403 && (await visit("dos", "7.0.0.1")) === 403, r);
  ok("y nadie más", (await visit("uno", "7.0.0.2")) === 200);
  let list = await json("blocks");
  ok("sale una vez, por 24 h", list.length === 1 && list[0].all && Math.round((list[0].until - list[0].at) / 36e5) === 24, list);
  r = await garita("unblock", "7.0.0.1");
  ok("unblock", r.code === 0 && (await visit("uno", "7.0.0.1")) === 200, r);
  r = await garita("unblock", "7.0.0.1");
  ok("si no estaba, lo dice", r.code === 1 && /no está/.test(r.err), r);

  await garita("block", "7.0.0.3", "forever", "--app", "dos");
  ok("block en un proyecto", (await visit("dos", "7.0.0.3")) === 403 && (await visit("uno", "7.0.0.3")) === 200);
  list = await json("blocks");
  ok("para siempre, y en cuál", list[0].until === null && list[0].app === "dos", list);
  ok("no sale en el otro", (await json("blocks", "--app", "uno")).length === 0);

  const bad = "/?q=%3Cscript%3Ealert(1)%3C/script%3E";
  r = await garita("trust", "7.0.0.4", "la", "oficina");
  ok("trust entra sin revisión", r.code === 0 && (await visit("uno", "7.0.0.4", bad)) === 200, r);
  ok("con su nota", (await json("trusted"))[0].note === "la oficina");
  r = await garita("block", "7.0.0.4");
  ok("no se bloquea a alguien de confianza", r.code === 1 && /confianza/.test(r.err), r);
  await garita("distrust", "7.0.0.4");
  ok("distrust", (await visit("uno", "7.0.0.4", bad)) === 403);
  r = await garita("attacks");
  ok("attacks", /7\.0\.0\.4/.test(r.out) && r.out.trim().split("\n").length === 2, r);
  ok("attacks busca", (await json("attacks", "7.0.0.4")).length === 1 && (await json("attacks", "nada-asi")).length === 0);

  await garita("mode", "uno", "off");
  ok("mode off en uno solo", (await visit("uno", "7.0.0.5", bad)) === 200 && (await visit("dos", "7.0.0.6", bad)) === 403);
  for (const [why, args] of [["modo", ["mode", "uno", "apagar"]], ["proyecto", ["mode", "tres", "off"]], ["--app", ["blocks", "--app", "tres"]], ["IP", ["block", "hola"]], ["rango enorme", ["block", "7.0.0.0/2"]], ["tiempo", ["block", "7.0.0.8", "3"]], ["orden", ["blokear"]], ["opción", ["blocks", "--jso"]]]) {
    r = await garita(...args);
    ok(`mal escrito: ${why}`, r.code === 1 && r.err.startsWith("waf: "), r);
  }
  ok("check", /2 proyectos/.test((await garita("check")).out) || (await garita("check")));
  r = readFileSync(join(dir, "data/audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  ok("queda en la auditoría", r.length > 2 && r.every((e) => e.via === "cli" && e.by) && r.some((e) => e.action === "block"), r);
} finally {
  waf.kill("SIGKILL");
  app.closeAllConnections();
  app.close();
  rmSync(dir, { recursive: true, force: true });
}
console.log(failed ? `${failed} fallas` : "todo bien");
process.exit(failed ? 1 : 0);
