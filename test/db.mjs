// De los archivos a la base: `node test/db.mjs <garita-cloud> <carpeta de mysql>`. Todo queda igual, y si la base se cae no se pierde nada.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { mysql } from "./mysql.mjs";

process.title = "garita-test";
const [CLOUD, BIN] = process.argv.slice(2);
const sha = (t) => createHash("sha256").update(t).digest("hex");
let failed = 0;
const ok = (name, pass, extra = "") => { if (!pass) failed++; console.log(pass ? "ok  " : "FALLA", name, pass ? "" : extra); };
const dir = mkdtempSync(join(tmpdir(), "garita-db-"));
const data = join(dir, "cloud");
mkdirSync(data);
const URL_ = "http://127.0.0.1:5870";
writeFileSync(join(dir, "garita.toml"), `listen="127.0.0.1:5870"\ndata_dir="${data}"\nurl="${URL_}"\nlanding=true\n[reputation]\nabuseipdb=""\nipsum=""\n`);

const at = Date.now();
const people = Array.from({ length: 40 }, (_, i) => ({
  id: `u${i}`, email: i === 1 ? "ñandú+😀@x.co" : `p${i}@x.co`, hash: `$argon2id$v=19$${i}`, verified: true, at: at - 1e6 + (i % 7),
  code: i % 3 ? null : { hash: sha(`${i}`), until: at + 1e6, tries: 2 }, mfa: i % 4 ? null : { secret: [0, 255, i], backup: [sha("b")], last: 59_000_000 }, mfa_new: null,
  chats: i % 5 ? [] : [{ id: "c", kind: "telegram", name: "Guardia 'noche' \\ \"x\"\n", key: "1:a", to: -100123456789, failed: false }],
}));
const users = {
  users: people,
  agents: [{ id: "a1", user: "u0", name: "Uno ", key: sha("gk_1"), at: at - 5, seen: at - 9, watch: true, told: false }, { id: "A1", user: "u1", name: "uno", key: sha("gk_2"), at: at - 4, seen: 0, watch: false, told: true }],
  keys: [{ id: "k", user: "u0", name: "llave", key: sha("gm_1"), write: true, at, used: 0 }],
  members: [{ agent: "a1", app: "tienda", user: "u2", role: "edit", by: "p0@x.co", at }, { agent: "a1", app: "Tienda", user: "u2", role: "view", by: "p0@x.co", at }],
  invites: [{ id: "i", agent: "a1", app: "tienda", email: "z@x.co", role: "admin", by: "p0@x.co", at, until: at + 1e8, key: sha("inv") }],
  icons: [{ agent: "a1", app: "tienda", id: "f0f0" }],
  sessions: { [sha("sesion")]: { user: "u0", until: at + 1e8, at, ip: "192.0.2.1", agent: "Navegador/1" }, [sha("otra")]: { user: "u2", until: at + 1e8, at, ip: "", agent: "" } },
};
const lessons = {
  heard: { "POST /x": { lesson: { method: "POST", path: "/x", query: "a=\u0000%27", body: "'; DROP TABLE users; -- 😀", agent: "", code: "" }, count: 3, first: at, last: at, by: ["ab"], codes: ["return 1"], dropped: false } },
  suggestions: [{ id: "s2", name: "Dos", about: "x", about_en: "y", code: "c\n".repeat(9000), at: at - 1 }, { id: "s1", name: "Uno", about: "x", about_en: "y", code: "c", at }],
  choices: { "a1/tienda/s1": { accepted: true, at }, "a1/Tienda/s1": { accepted: false, at } },
};
const places = [{ net: "203.0.113.0/24", cc: "CO", lat: 4.57, lon: -74.29 }, { net: "2001:db8::/48", cc: "US", lat: 39.1, lon: -0.1 }];
const photo = Buffer.from("89504e470d0a1a0a0000ff00", "hex");
const files = { "users.json": users, "lessons.json": lessons, "places.json": places };
for (const [name, what] of Object.entries(files)) writeFileSync(join(data, name), JSON.stringify(what));
writeFileSync(join(data, "icon-f0f0"), photo);

const db = await mysql(BIN);
writeFileSync(join(dir, "db.url"), db.url);
let cloud;
const until = async (check, ms = 15_000) => {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 50))) { const got = await Promise.resolve().then(check).catch(() => false); if (got) return got; }
  return false;
};
const start = () => {
  cloud = spawn(CLOUD, [join(dir, "garita.toml")], { env: { ...process.env, CREDENTIALS_DIRECTORY: dir }, stdio: ["ignore", "pipe", "pipe"] });
  cloud.said = "";
  for (const s of [cloud.stdout, cloud.stderr]) s.on("data", (d) => (cloud.said += d));
  return until(() => fetch(`${URL_}/health`).then((r) => r.ok));
};
const stop = () => new Promise((r) => (cloud.once("exit", r), cloud.kill("SIGTERM")));
process.on("exit", () => cloud?.kill("SIGKILL"));
const api = async (action, body = {}, token = "sesion") => {
  const r = await fetch(`${URL_}/api/${action}`, { method: "POST", body: JSON.stringify(body), headers: { authorization: `Bearer ${token}`, "x-real-ip": "192.0.2.9" } });
  return { status: r.status, ...(await r.json().catch(() => ({}))) };
};
/** Una tabla, leída por fuera de Garita. */
const table = (name) => db.ask(`SELECT JSON_OBJECT(${db.ask(`SELECT GROUP_CONCAT(CONCAT('"', column_name, '",', IF(data_type = 'tinyint', CONCAT('CAST(IF(\`', column_name, '\`, "true", "false") AS JSON)'), CONCAT('\`', column_name, '\`')))) FROM information_schema.columns WHERE table_schema = 'garita' AND table_name = '${name}'`)}) FROM \`${name}\``).split("\n").filter(Boolean).map((l) => JSON.parse(l));
const renamed = (o, names) => Object.fromEntries(Object.entries(o).map(([k, v]) => [names[k] ?? k, v]));
const calm = (x) => (Array.isArray(x) ? x.map(calm) : x && typeof x === "object" ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, calm(x[k])])) : x);
const sorted = (list) => list.map((x) => JSON.stringify(calm(x))).sort();
const same = (name, list, names = {}) => {
  const [got, want] = [sorted(table(name)), sorted(list.map((x) => renamed(x, names)))];
  ok(`${name}: ${want.length} iguales`, want.length > 0 && isDeepStrictEqual(got, want), `${got}\n${want}`);
};
const everything = () => {
  same("users", users.users, { hash: "password" });
  same("workspaces", users.agents, { user: "user_id", key: "key_hash" });
  same("mcp_keys", users.keys, { user: "user_id", key: "key_hash", write: "can_write" });
  const team = { agent: "workspace_id", app: "project", user: "user_id", by: "invited_by", key: "key_hash" };
  same("members", users.members, team);
  same("invites", users.invites, team);
  same("icons", users.icons, { ...team, id: "picture_id" });
  same("sessions", Object.entries(users.sessions).map(([token_hash, s]) => ({ token_hash, ...s })), { user: "user_id", agent: "browser" });
  same("lessons", Object.entries(lessons.heard).map(([id, h]) => ({ id, ...h })), { by: "accounts" });
  same("suggestions", lessons.suggestions, { about: "about_es" });
  same("choices", Object.entries(lessons.choices).map(([place, c]) => ({ place, ...c })));
  same("places", places, { cc: "country" });
};

ok("arranca y se pasa a la base", await start(), cloud.said);
everything();
ok("la foto, byte por byte", db.ask("SELECT HEX(image) FROM pictures").toLowerCase() === photo.toString("hex") && Buffer.from(await (await fetch(`${URL_}/icons/f0f0`)).arrayBuffer()).equals(photo));
ok("los archivos quedan como estaban", Object.entries(files).every(([n, w]) => n === "places.json" || readFileSync(join(data, n), "utf8") === JSON.stringify(w)));
ok("quien estaba adentro sigue adentro", (await api("me")).email === "p0@x.co" && (await api("me", {}, "nada")).status === 401);

await until(() => +db.ask("SELECT COUNT(*) FROM signs") > 100);
const list = await api("catalog");
ok("las fichas", list.flaws?.length > 90 && list.signs.length > 100 && +db.ask("SELECT COUNT(*) FROM signs") === list.signs.length && (await fetch(`${URL_}/api/catalog`, { method: "POST" })).status === 401);
ok("una ficha", (await api("flaw", { id: "CVE-2021-44228" })).name === "Log4Shell" && (await api("flaw", { id: "CVE-1' OR 1" })).status === 404);

/** Todas las fichas tienen su escena. */
const told = () => db.ask("SELECT COUNT(story) > 100 AND COUNT(story) = COUNT(*) FROM flaws") === "1";
const web = async (path) => { const r = await fetch(`${URL_}${path}`, { redirect: "manual" }); return { status: r.status, robots: r.headers.get("x-robots-tag"), to: r.headers.get("location"), text: await r.text() }; };
ok("la escena sale de la base, en los dos idiomas", told() && Object.values((await api("flaw", { id: "CWE-89" })).scene).every((s) => s.startsWith('<div class="scene"')));
let seen = await web("/cve/CVE-2021-44228");
ok("la página pública, para buscadores", seen.status === 200 && seen.robots === "all" && seen.text.includes("Log4Shell") && !seen.text.includes(" style="));
seen = [await web("/en/cve/cve-2021-44228"), await web("/cve/CVE-1999-0001"), await web("/sitemap.xml"), await web("/robots.txt")];
ok("direcciones, mapa y robots", seen[0].status === 301 && seen[0].to === "/en/cve/CVE-2021-44228" && seen[1].status === 404 && seen[1].robots === "noindex, nofollow" && seen[2].text.includes(`<loc>${URL_}/en/cwe/CWE-89</loc>`) && seen[3].text.includes(`Sitemap: ${URL_}/sitemap.xml`));
// lo cambiado a mano en la base
db.ask(`UPDATE flaws SET story = JSON_SET(story, '$.title.es', 'Cambiado <b>a mano') WHERE id = 'CWE-79'`);
db.ask("INSERT INTO flaws (id, name, about_es, about_en, title, description, vector, published, modified, details, story) SELECT 'CVE-2099-12345', 'Nueva', about_es, about_en, title, description, vector, published, modified, details, story FROM flaws WHERE id = 'CVE-2021-44228'");

await api("add-agent", { name: "Tres 😀" });
ok("lo nuevo se escribe ya", db.ask("SELECT name FROM workspaces WHERE user_id = 'u0' ORDER BY at DESC LIMIT 1") === "Tres 😀");
await stop();
await start();
ok("reiniciar no repite la mudanza ni pierde lo nuevo", !cloud.said.includes("ahora vive") && db.ask("SELECT COUNT(*) FROM workspaces") === "3" && (await api("me")).email === "p0@x.co", cloud.said);

await until(async () => (await web("/cve/CVE-2099-12345")).status === 200);
seen = [await web("/cwe/CWE-79"), await web("/cve/CVE-2099-12345"), await web("/cve")];
ok("se respeta, y una falla nueva tiene página", seen[0].text.includes("Cambiado &lt;b&gt;a mano") && seen[1].status === 200 && seen[2].text.includes(`="/cve/CVE-2099-12345"`));
// una base de antes, sin escenas
await stop();
db.ask("DELETE FROM flaws WHERE id = 'CVE-2099-12345'");
db.ask("ALTER TABLE flaws DROP COLUMN story");
await start();
ok("una base anterior recibe sus escenas", await until(told) && (await web("/cwe/CWE-79")).text.includes('class="scene"'), cloud.said);

await db.halt();
ok("sin base se sigue viendo todo", (await api("me")).email === "p0@x.co" && (await api("catalog")).signs.length > 100);
const lost = await api("add-agent", { name: "Perdido" });
ok("y no se dice que guardó algo que no guardó", lost.status === 500 && !JSON.stringify(await api("agents")).includes("Perdido"), JSON.stringify(lost));
await db.start();
ok("al volver, sigue", (await api("add-agent", { name: "Cuatro" })).status === 200 && db.ask("SELECT COUNT(*) FROM workspaces") === "4" && db.ask("SELECT COUNT(*) FROM users") === "40");
await stop();

// una fila que no es de Garita, sin la marca de la mudanza: no se pisa
db.ask("DELETE FROM imports WHERE file = 'users.json'");
await Promise.race([start(), new Promise((r) => cloud.once("exit", r))]);
ok("no pisa tablas que no conoce", cloud.exitCode === 1 && db.ask("SELECT COUNT(*) FROM users") === "40", cloud.said);

console.log(failed ? `${failed} fallas` : "todo bien");
process.exit(failed ? 1 : 0);
