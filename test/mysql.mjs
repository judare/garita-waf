// Un MySQL 8 solo para las pruebas: carpeta temporal, sin puerto, por socket. `bin` = la carpeta con mysqld, mysql y mysqldump.
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";

export async function mysql(bin) {
  // corta: la ruta de un socket no puede pasar de 104 letras
  const dir = mkdtempSync("/tmp/garita-db-");
  const socket = join(dir, "s");
  const args = ["--no-defaults", `--datadir=${dir}/data`];
  execFileSync(join(bin, "mysqld"), [...args, "--initialize-insecure"], { stdio: "ignore" });
  let server;
  const run = (tool, ...rest) => execFileSync(join(bin, tool), ["--no-defaults", `--socket=${socket}`, "-uroot", ...rest], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 28 });
  const start = async () => {
    server = spawn(join(bin, "mysqld"), [...args, `--socket=${socket}`, "--skip-networking", "--mysqlx=OFF"], { stdio: "ignore" });
    for (let i = 0; ; i++) {
      try { run("mysql", "-e", "SELECT 1"); return; } catch (e) { if (i > 100) throw e; await new Promise((r) => setTimeout(r, 200)); }
    }
  };
  const halt = () => new Promise((r) => (server.once("exit", r), server.kill("SIGTERM")));
  await start();
  process.on("exit", () => (server.kill("SIGKILL"), rmSync(dir, { recursive: true, force: true })));
  run("mysql", "-e", "CREATE DATABASE garita; CREATE USER garita@localhost IDENTIFIED BY 'clave'; GRANT ALL ON garita.* TO garita@localhost");
  return {
    url: `mysql://garita:clave@localhost/garita?socket=${encodeURIComponent(socket)}\n`,
    start,
    halt,
    stop: () => server.kill("SIGKILL"),
    ask: (sql) => run("mysql", "garita", "-NBre", sql).trimEnd(),
    /** Sin decir cuáles: todas menos las fichas, que son públicas */
    dump: (...tables) => run("mysqldump", "--skip-extended-insert", "--ignore-table=garita.flaws", "--ignore-table=garita.signs", "garita", ...tables),
  };
}
