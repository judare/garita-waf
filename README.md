<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/img/logo-claro.svg">
    <img src="docs/img/logo-oscuro.svg" width="96" alt="Garita logo">
  </picture>
</p>

<h1 align="center">Garita WAF</h1>

A WAF for your apps. A *garita* is the sentry box on a fortress wall: it stands between nginx and your apps, checks every request, rejects attacks and blocks IPs. Your server runs a single Rust binary, with no database; the panel (React) lives apart, in the cloud, and keeps nothing from your projects.

```
APIs             nginx → WAF :4500 → app        (HTTP, streaming and WebSocket)
Static sites     nginx ⇢ WAF :4501 (allowed?) → files
Panel            browser → cloud ⇠ waf connect ⇢ WAF   (your server opens the connection)
```

If the WAF goes down, nginx goes straight to the app: you lose the protection, not the service.

<img src="docs/img/map.webp" alt="Traffic: a globe with requests as they arrive and, in gray, the countries that are not let in">

| Attacks | What that IP did before |
| --- | --- |
| <img src="docs/img/attacks.webp" alt="Attacks by day, with who, when and the result"> | <img src="docs/img/detail.webp" alt="Detail of an attack, with the earlier requests from the same IP"> |
| **Overview** | **Routes** |
| <img src="docs/img/overview.webp" alt="Requests, stopped, errors and times over the last 24 hours"> | <img src="docs/img/routes.webp" alt="Routes learned from traffic, by folder"> |

<sub>Made-up data: the IPs are reserved for documentation.</sub>

## Install

On a Linux server with systemd (x86_64 or ARM; with one older than 235, like Amazon Linux 2, the installer adapts the service and it runs less confined) and nginx:

1. In the panel, [garita.run](https://garita.run), create your account and **Add server**: it gives you a key and the line to install.
2. Run it on the server:

```sh
curl -fsSL https://github.com/judare/garita-waf/releases/latest/download/install.sh | sudo bash -s -- --url https://garita.run --key gk_…
```

It downloads the latest release, verifies its checksum, starts it and connects it. To update it, `sudo garita update` (the panel tells you when there is a new version); if the new one does not start, the previous one comes back. Without `--url` and `--key` it protects just the same, with no panel. Server settings (its place on the map, trusted IPs) go in `/etc/waf/waf.toml`.

## What it does

- **Uploads** (`src/files.rs`): the name and first 4 KB of every file, in a form, as the whole body or in base64 inside JSON. Programs posing as photos, server pages, SVG with scripts and the EICAR test file are rejected; macros, scripts and archives with a program inside are only logged. It is not an antivirus: it does not know virus signatures.
- **Body size**: the largest body a project takes, in MB (50, only logged until you set the rule to reject or block), and another one per route in Routes. Over it, 413.
- **Rules** (`src/rules.rs`): path scanning, SQL injection, remote execution, path traversal, XSS, attack tools and dangerous uploads, plus signatures of known flaws (Log4Shell, Spring4Shell, React2Shell, PHP2Shell, ThinkPHP, Fastjson, Next.js middleware…): they buy time, they do not replace updating. The panel shows an example and the CVE of each one. A value sent as a hexadecimal, binary or octal number (`0x1F`, `0b101`) is only logged until you set it to reject or block; crypto addresses pass. What comes disguised (comments, HTML entities, double URL encoding, base64, `fromCharCode`) is opened and checked too. Paths another kind of app would serve (`.php`, `/wp-admin`) wait for your app's answer when the WAF is the proxy: if it serves them they pass, if it says 404 they count as path scanning. How well it does, against other WAFs: [`docs/measurement.md`](docs/measurement.md). The unmistakable (`/.env`, `/wp-login.php`) blocks the IP the first time; the doubtful is rejected, and blocks after 3 in an hour or whatever the project sets. Rules › Path scanning has a **strict level** (any hidden file, `.yml`, `.log`, `.key`, `/solr`…), off by default, which warns you if the app does use one, and the project's **trap paths**: whoever asks for one is blocked at once.
- **By tool**: MongoDB, GraphQL, Redis and Elasticsearch are each their own type, with their own mode and their own exception per route: an app that takes queries for one of them on purpose turns off only that one. GraphQL (schema, over 10 queries per request, a field repeated over 20 times, over 15 levels) is only rejected: Postman and code generators ask for the schema too.
- **Headers**: all of them, `Cookie` and `Authorization` included, and the start of every JWT (`alg: none`, a `kid` with an injection, `jku`). A `Referer` from the same site only gets the unmistakable: it is a page of the app, already checked. What someone could write without bad intent (`; ls`, `' or x in (…)`, a remote `<form>`, `X-HTTP-Method-Override`, `jku`) starts by only logging.
- **Many errors from one IP** (`Engine::answered`): how many of the app's answers in 5 minutes block it, with a number for each: 20 with 401, 50 with 403 and 30 with 500. Only different attempts count (route, credential and data), so a tab with an expired session does not add up, and if the app is failing for more than half of its visitors nobody is blocked. It needs to be the proxy: with nginx's `auth_request` the answer is not seen.
- **Neural network** (`src/neural.rs`, `src/behavior.rs`, `src/crowds.rs`): it groups the accounts and IPs that use a project alike, deciding on its own how many groups there are (up to 8) and who goes where from their last 30 days, and compares each one with its group; whoever is new or in no group is compared with the whole project. You can see who is in each group, rename it, and move people or take them out: that stays when the groups are remade every day, and someone who changes group on their own is pointed out for 7 days. Two small autoencoders (about 600 weights each, trained on the server itself, in the background and at the lowest priority, with a cap on CPU (20 % of one core) and RAM (32 MB) that you set per project) learn what a normal hour looks like, one for groups and one for the whole project, and give every account, or every IP when the session has no known owner, an oddity score from 0 to 100 while it uses the app, and why: items opened and whether in order, routes, IPs, countries, devices, accounts per IP, share of 401, 403, 404 and 500, writes, pace, and how it compares with its own past. It can be off, only log (as it starts) or reject; you choose from which score it logs (90) and rejects (97), looking at the scores of the last 24 hours. Rejecting answers 429 until the hour ends; it never blocks the IP, because odd is not bad, and "It is normal" stops it from pointing at someone. It starts pointing after 300 hours of use (one account in one hour is one) over 3 days, learns again every day, and hours with an attack or a rejection teach it nothing. Each hour leaves one line per account or IP in `behavior/` (counts only, no routes nor data), 30 days and at most 5 MB a day; nothing from a private project.
- **Blocks** (`rules::severity`): how long depends on what it did, and each project can change it for each of the four levels (Rules › How long a block lasts). Unless changed: **Permanent**: remote execution, attack tools and trap paths. **30 days**: SQL injection, path traversal tampered objects or tokens, and MongoDB, Redis or Elasticsearch commands. **7 days**: path scanning, XSS, dangerous uploads, Tor and fake Google or Bing. **24 hours**: the rest, and anything found in a body, where people do paste code. An attack from an IP that already fell in the last 30 days goes up a level, never to permanent. Whoever attacks while already blocked, an IP or an account, gets the new time added to what was left (each rule once an hour, up to a year), and if that attack is a permanent one the block becomes permanent; just calling again adds nothing. Attacks block on every project; what each project decides (countries, VPN, bots, size, accounts, many errors) blocks only there.
- **Accounts on a blocked IP**: with `[identity]`, the users seen on it in the last 30 days (or the customer, if the app sends no user) are kept out too, from any IP, until that block ends or is lifted. Trusted accounts are not. In an office or on mobile data that reaches other people.
- **Flooding**: going over the limit per minute keeps the IP out for 24 hours, unless changed; on reject, it only waits for the next minute (429). It is counted per IP; with `[identity]` it can be per user or per customer instead (Rules, or `flood_by`), and then the account is what gets blocked, not its IPs. Whoever has no session is always counted per IP.
- **Guessing**: 20 different routes that do not exist within 5 minutes, making up more than half of what it asks for, keep the IP out for 24 hours. It catches `ffuf` even disguised as a browser. Images on a page do not count, nor do single items under a folder that does respond.
- **Body**: it reads the first 1 MB of JSON, forms (with files too: their text fields, wherever they are), XML and text, compressed or in UTF-16 (`src/body.rs`). By default it rejects what it finds without blocking the IP; projects from before this was the default keep only logging until you change it. On reject or block it does not pass; on block the IP only falls after 10 in an hour, because people do paste code into chats.
- **How it works**: Rules › How it works draws the path of a request, in the order it is checked, with the rules that are on, what each one does and when it asks outside the server: a canvas you can zoom, rearrange and download as SVG, with Garita and your app as containers, nginx's part and what stays outside. A player runs a case step by step (a normal visit, an SQL injection, Garita down...) and shows, node by node, where it stops under the project's current rules; nothing is sent.
- **Performance** (`src/cost.rs`): Rules › Performance shows the milliseconds each active rule adds to a request on average, timed on 1 in 8 real requests over the last hour or two. The project's `onRequest` and `onResponse` are listed there too.
- **Modes** per project, rule and route, from the panel: block (rejects and blocks the IP), reject (only that request), log only (it passes, but shows in Attacks) or do not check.
- **Tor and VPN**: public lists in `/opt/waf/lists`, refreshed every 6 hours (`waf-lists.timer`). Tor is blocked; VPN is only logged until the project says otherwise, because many real people browse that way.
- **Countries**: off until the project chooses which ones stay out, or which are the only ones allowed. An IP with no known country passes.
- **Providers**: a project can leave out an internet provider, an ASN or a VPN, from Rules or from an attack; it first tells you how many people came through it in 24 h. It recognizes iCloud Private Relay, Cloudflare WARP, NordVPN, Mullvad, Private Internet Access and IVPN, which publish their networks; for the rest it only knows they are a VPN. iCloud Private Relay is ordinary people with an iPhone or a Mac.
- **IP reputation** (`src/reputation.rs`): off by default. When it is on, the server asks Garita's cloud how bad each arriving IP is, over its authenticated connection, and remembers the answer for as long as the cloud says. Each project sets from what score and how many reports it rejects, and from what it blocks for 24 h; both numbers must be met. An unknown IP waits up to 300 ms; with no answer it gets in. The panel shows the score next to each IP. **While it is on, that server sends the cloud every public IP that arrives, and the ones it blocks for an attack** (never those of a `private` project's attacks). Real Google and Bing always get in.
- **Honeypot** (`src/honeypot.rs`, `src/decoy.rs`): off by default, per project. On a static site it needs `waf-errors.conf` and `waf-error-page.conf`: `garita update` does not touch the ones you have, so copy them from `deploy/nginx` and reload nginx. When it is on, every blocked IP, whatever rule blocked it, every clear attack and every IP rejected for its reputation get made-up answers instead of a 403: a fake `.env`, a WordPress login, a database error, the output of a command that never ran. Nothing reaches the app, nothing they send is ever executed, and answers are slow on purpose (64 at once at most). They are the same for one visitor and different for everyone else. Each kind of decoy turns off on its own (a Git repository that can be cloned, GraphQL, Swagger, an MCP server, Spring, webshells…), and none answers on a route the app uses. The project chooses who goes in by what rejected them: attacks by severity, reputation, countries, or its own rules. Its own tab shows what each one was after, step by step: paths, headers, bodies up to 64 KB, commands, uploads and passwords tried (masked), for 30 days, only on your server; from any request you can start a rule. The pages it shows (WordPress, phpMyAdmin, Adminer, Jenkins, Grafana, phpinfo…) are plain HTML files in [`honeypot/`](honeypot/README.md). Some answers carry a note no person would see, written for AI agents: add two numbers spelled out in words and request an address. Whoever does it is marked as a likely AI, with how long it took; it is only a hint. The keys in those fake files are decoys: whoever uses one, from any IP, is blocked and you get an email. You can add routes of your own that the honeypot answers without blocking. Someone on a blocked IP who is not attacking sees a plain 503, and only the path is kept. **While it is on, that server tells the cloud about attacks no rule knew, and the rules you make from them**, without IPs, domains or keys.
- **Suggested rules** (`src/cloud/lessons.rs`): with what honeypots tell, whoever is in `reviewers` of `garita.toml` writes and publishes a rule. The owner and admins of each project see it in Rules as a suggestion, with its code; it reaches the server only if they accept it, and starts by only logging.
- **Bots** (`src/bots.rs`): automated browsers, anyone posing as Google or Bing (checked against their official ranges), crawlers and programs. By default it only logs. The doubtful is never blocked. A fully disguised automated browser does not show in the headers.
- **Custom rules** (`src/scripts.rs`): with conditions or in JavaScript, with `request` (path, query, headers, body, country, VPN, Tor, bot) and `block`, `ban` and `log`. How to write them, for a person or an agent: [`docs/custom-rules.md`](docs/custom-rules.md). They can remember things between requests with `memory`. They run in QuickJS with no network or disk, with 10 ms and 16 MB per request; if one fails, the request passes and the panel says so.
- **Project code** (`src/hooks.rs`): optional, one per project. `onRequest` sees each request before it is checked, and `onResponse` each answer before it is sent; both can change it: open encrypted bodies, count attempts per IP, user or customer, answer on their own, or reshape the WAF's rejections. Bodies, encryption, secrets and memory are in Rust. Only the server's owner can change it, with two-step verification, and secrets never leave the server. If it fails, the project chooses whether the request passes or gets a 503: [`docs/project-code.md`](docs/project-code.md).
- **Accounts** (`src/identity.rs`): optional. With `[identity]` in its file, the WAF asks a route of the app who each token belongs to: the customer, the user and their risk show in Stream, Attacks and Traffic, each account has its own page (IPs, routes, countries) and can be blocked whatever IP it uses. Depending on what the app sends, more rules turn on (high risk, two countries, many IPs) and so do conditions for custom rules. How to build that route: [`docs/identity.md`](docs/identity.md).
- **One at a time** (`Engine::turn`): against race conditions. On the routes you choose, a user (or a whole customer) cannot send another request until the app answers the previous one, from any IP. Off by default.
- **New fields** (`src/fields.rs`): it learns which fields each route receives, and their types, from JSON and forms. After 3 days and 100 requests with nothing new, it logs and alerts when one arrives that never had (`isAdmin` in `POST /profile`) or changes type. It never stops anything, and keeps names and types, not values. It needs to be the proxy.
- **Alerts** (`src/alerts.rs`): an email when there is a new attack, and another if the server goes 5 minutes without connecting. They go to the account's email. They also go to Telegram, Slack or Discord (`src/cloud/chat.rs`), up to 5 per account, chosen in Settings › Alerts. They say how serious it is, what it was after, from which IP and country, against which path, how it ended and what to do. What was sent, and whose session it was, are only seen in the panel.
- **AI assistants** (MCP): Claude Code, Cursor or any other MCP client can look up attacks, try and create rules, and block, with a key that only reads or also makes changes: [`docs/mcp.md`](docs/mcp.md) (in Spanish).
- **Turn routes off**: a route or folder that is off answers 503 without reaching the app, for everyone and in any mode.
- **Error pages**: nginx's are never seen; the WAF serves its own (`src/page.html`, or JSON if it is not a browser).
- **Routes**: learned from traffic (`GET /v1/users/:id`), with what each one answers (a page, JSON, XML, an image, a file…) as its icon; a folder shows what almost all of its routes answer. Each one, or a group (`POST /v1/auth/*`), can have a limit per minute, who gets in, a mode and what not to check. `{name}` is exactly one segment (`/pay/{token}`), and `{name:24+}` one of 24 or more letters, digits, `-` or `_`: `GET /{token:24+}` opens payment links and not `/admin`. The panel shows them by folder. The most specific wins; what it does not say is inherited from its folder, and what is not checked adds up. Exceptions go here, not in the project's file.
- **Grades** (`src/grade.rs`, `src/usage.rs`): each route, folder and project gets a grade from A to E, only for what applies to it. After a week watching how a route is used, it suggests the largest body, the only content type (JSON, forms, multipart, XML or text), a limit per minute and, if at most 10 customers and 10 IPs use it, letting in only those. They are applied to one route, a few or a whole folder. Over any of them the request is rejected; each route can choose, for each one, to block too. It needs to be the proxy.
- **More than usual** (`Usage::tick`): off by default, per route or folder. It learns how many requests each route gets at each hour of the day and, after 3 days, logs and alerts when in an hour it gets 2, 3, 5 or 10 times that. At most once every 6 hours per route.
- **Your app's security** (`src/findings.rs`): another grade, for the app and not for the WAF. From the traffic it says what the app should fix: answers with passwords, keys, full card numbers or people's emails without a session, sessions that never expire or last over 30 days, secrets in the URL, errors with internals, unprotected session cookies and the server's version. It reads the first 64 KB of one answer per route every 5 seconds, after it was sent: it never delays or stops anything, and keeps the name of the field, not the data. Each one closes by itself when it is not seen for 3 days, or someone marks it as fixed; if it happens again, it reopens.
- **Groups** (in Trust): named IPs and ranges. A route can let in only certain groups; their requests are still checked. To close a whole project except a few routes, Routes › Who gets in: choose the groups and list what stays open to the internet. A fully trusted one enters any route unchecked. With `[identity]` you can also trust a user or a customer.
- **Scope**: rules and routes belong to each project. An automatic block applies to all of them; a manual one or a trusted IP, to the project, unless "In all" is checked.
- **Traffic and Stream**: statuses and times only where the WAF is the proxy; for a static site it sees the request, not the response. Keys and free text are hidden in URLs.
- **Map**: location and internet provider come from DB-IP (City Lite and ASN Lite) on the server; no IP goes to an outside service for this. They update every month (`waf-geo.timer`). The background does come from OpenFreeMap, and the sea depth from NOAA's ETOPO1 (`ui/sea.py`). The server shows where its public IP is, unless `location` says otherwise. Click a country to see who comes from it, and block it or let it in.
- **Corrected countries** (`src/cloud/places.rs`): when the database puts a network in the wrong country, whoever is in `reviewers` says where it is from, in their account › For everyone. It reaches every connected server within seconds, and stays there if the cloud goes down.
- **Networks spread across countries** (`src/cloud/areas.rs`): Cloudflare (WARP), Apple (iCloud Private Relay) and Starlink give each country some of their IPs and publish which. The cloud downloads those lists every 6 hours, merges them and sends them to every connected server; a correction made by hand wins over them. Change or turn off each one in `[location]` of `garita.toml`.
- **Folder and private**: a project can be just a folder of a domain (`example.com/shop`). With `private = true` it protects the same but does not store IP, location, browser or query; only an IP that ends up blocked.
- **Activity**: every request of the last half hour stays in memory, attack or not, to search in Stream (longer with little traffic: up to 10,000 per project; with a lot, the cap of 200,000 across all of them rules). A normal restart keeps them.
- **Audit** (`src/activity.rs`): each attack is stored with what that IP had been doing in every project (its last 500 requests, or 5,000 if it was blocked; without the body) in `/var/lib/waf/activity`, for 30 days and up to 200 MB; if they do not fit, blocks are the last to be deleted. You see it when you open an attack or a block. There is none for a `private` project.
- Attacks do not store the URL query or the body; only the piece that matched (120 characters). Activity does keep the URL, with keys and free text hidden. 30 days of history.

| File | What |
| --- | --- |
| `src/engine.rs` | Decides whether it passes |
| `src/proxy.rs` | Proxy and nginx check |
| `src/store.rs` | Memory and its copy on disk (`/var/lib/waf`) |
| `src/behavior.rs`, `src/neural.rs` | What each account or IP does in an hour, and the network that says how odd it is |
| `src/stats.rs` | Traffic, errors, routes and what is coming in (Stream) |
| `src/usage.rs`, `src/grade.rs` | How each route is used, and its grade and improvements |
| `src/findings.rs` | What the app itself should fix |
| `src/trend.rs` | How attacks have evolved, against the period before |
| `src/activity.rs` | What an attacking IP had been doing |
| `src/scripts.rs` | Custom rules in JavaScript |
| `src/hooks.rs`, `src/around.rs`, `src/tools.rs` | The project's code: how it runs, when, and what it can use |
| `src/memory.rs`, `src/secrets.rs` | What rules and code remember, and the secrets they use |
| `src/identity.rs` | Asks the app who each session belongs to |
| `src/accounts.rs` | What each account has done in 30 days |
| `src/alerts.rs` | Which attacks to alert about |
| `src/bots.rs` | Recognizes bots |
| `src/body.rs` | Leaves the body as the app will read it |
| `src/lists.rs` | Networks of Tor, VPNs, Google and Bing |
| `src/reputation.rs` | Asks the cloud how bad an IP is, and remembers it |
| `src/geo.rs` | Where an IP is and who provides its internet |
| `src/admin.rs` | What the panel sees and changes; only answers on a local socket |
| `src/link.rs` | `waf connect`: the connection to the cloud |
| `src/cli.rs` | `garita …`: the server's command line |
| `src/cloud/` | The cloud: accounts, keys, agent connections and MCP |
| `ui/` | Panel; its build goes inside the cloud binary |

## Add a project

The WAF knows nobody: each project brings its own file, which lives in **its** repo and is installed to `/etc/waf/apps/<id>.toml`. Deploying the WAF does not touch your projects.

1. Copy `deploy/app.example.toml` to the project's repo as `<id>.toml`, starting with `mode = "monitor"`.
2. Look for false positives in its real traffic: `zcat -f access.log* | waf replay /etc/waf/waf.toml`. Whatever answered 2xx and is not a scanner needs an exception in Routes.
3. On the server, `curl -fsSL https://github.com/judare/garita-waf/releases/latest/download/install.sh | sudo bash -s -- <id>.toml`: installs the WAF if missing, checks the config, restarts and, if something fails, rolls back. With the WAF already installed it is the same as `sudo /opt/waf/project.sh <id>.toml`, and from your computer, `WAF_SSH="ssh …" deploy/project.sh <id>.toml`. To remove it: `project.sh --remove <id>`.
   - **App on another machine**: `upstream = "10.0.0.5:5000"` (the IP, not a name). `project.sh` opens only that IP to the service. Traffic between the two is unencrypted HTTP: use a private network or a tunnel (WireGuard), and on that machine open the port only to this server's IP, or people could get in without going through the WAF.
4. In nginx:
   - **API**: copy `deploy/nginx/app-upstream.example.conf` to `conf.d/` with your names (the WAF first, the app as `backup`) and point `proxy_pass` there with `Host`, `X-Real-IP` and `X-Forwarded-For`.
   - **Static**: `include snippets/waf-check.conf;` in its `server`.
   - **Both**: `include snippets/waf-error-page.conf;` in its `server`, so the WAF shows the errors. A `location` with its own `error_page` also includes `waf-errors.conf`.
5. Watch Attacks for a while and switch it to "Block" in the panel, or remove `mode` from the file.

What you change in the panel wins over the file and is stored in `/var/lib/waf`, on the server.

## Command line

On the server, with or without a panel (`garita help` lists everything; its messages are in Spanish):

```sh
sudo garita status                  # version, panel connection and each project
sudo garita attacks [text]          # latest attacks; the text matches an IP, path or rule
sudo garita blocks                  # who is blocked, and until when
sudo garita block 203.0.113.7 12h   # 30m, 12h, 7d or forever; 24h if not given
sudo garita unblock 203.0.113.7
sudo garita trust 203.0.113.7 office
sudo garita import shop list.json   # blocks and trust from another WAF
sudo garita mode shop monitor       # block, deny, monitor or off
sudo garita script shop code.js     # the project's code; off removes it
sudo garita secret set shop KEY     # a secret for that code
sudo garita memory shop [text]      # what it remembers, and garita forget to delete it
sudo garita logs -f
sudo garita update
```

`garita import` keeps why, since when and until when. It can be repeated: what is already there stays, and what someone decided here wins. With one bad value nothing goes in. Times are in milliseconds; without `until`, it lasts until someone lifts it:

```json
{
  "blocks": [{ "ip": "203.0.113.7", "kind": "sqli", "note": "why", "at": 1767225600000, "until": null }],
  "trusted": [{ "ip": "198.51.100.0/24", "note": "office" }],
  "accounts": [{ "by": "customer", "id": "7", "note": "fraud" }],
  "trusted_accounts": [{ "by": "user", "id": "12", "name": "Ana" }]
}
```

`--app <id>` limits it to one project, and `--json` is for scripts. It goes through the same door as the panel (`<data_dir>/panel.sock`, only for root and the service's user).

## The agent and the cloud

Two binaries from the same repo. The release only ships the agent.

- **The agent** (`waf`) decides on its own. Everything it knows (attacks, traffic, sessions, settings, rules) stays on its server. If the cloud goes down, it protects just the same.
- **Its connection** (`waf connect`, `waf-cloud.service`): the WAF serves anyone, so it does not reach the internet. This other process does: it holds the key, opens **one** connection to the cloud and answers through it what the panel asks. No ports are opened on the server.
- **The cloud** (`garita-cloud`, `src/cloud`): keeps in MySQL, or in `users.json` without a database ([`docs/base-de-datos.md`](docs/base-de-datos.md)), the accounts, who was invited to which project, the name of each server, when it was last seen and the hash of its key; and, next to it, the photo someone uploads for a project. If a server turns on IP reputation, it also keeps the IPs that server blocked for an attack, for 30 days, with the type of attack and a mark of which account reported it; the IPs it asks about are not stored. If one turns on the honeypot, it keeps in `lessons.json` the new attacks it tells (method, path, body and browser, without IPs, domains or keys), for 30 days, with a mark of which account told them. Nothing else from your projects: that goes through its memory to whoever is looking at it and is never written. Whoever runs the cloud can change the agents' settings: use one you trust, or your own.
- **The reputation service** (`src/cloud/reputation.rs`) joins two databases: public lists ([AbuseIPDB](https://www.abuseipdb.com/) through [borestad/blocklist-abuseipdb](https://github.com/borestad/blocklist-abuseipdb), and [ipsum](https://github.com/stamparm/ipsum)), downloaded every 6 hours, and what the agents report. It only answers connected agents. Reports alone never go over 70 of 100, and they count by account, so no one can get someone else blocked by default by accusing them. Change or turn off each list in `[reputation]` of `garita.toml`.
- **The browser** keeps the last thing it showed (IndexedDB) to open instantly while fresh data arrives. It is erased when you sign out.
- **Accounts**: the email is confirmed with a code, passwords have 10 characters or more, and you can require a second step (TOTP, with 10 backup codes). Sessions last 7 days.
- **Teams** (`src/cloud/team.rs`): invite others to a single project, by email, as *View only*, *Can edit* or *Admin* (who also invites). They only see that project; the server, its key, its alerts and anything that applies to every project stay with its owner. The cloud checks each request before it reaches the agent.
- **Alerts by email** go to the account, and in Settings › Alerts the owner can add up to 10 more addresses per project. Each one only gets that project's alerts, after accepting from its own inbox, and every alert has a link to stop them.

Your own cloud:

1. `WAF_SSH="ssh …" deploy/cloud/deploy.sh`. The first time it leaves `/etc/garita/garita.toml` for you to fill in.
2. Your Resend key, in `/etc/garita/resend.key` (owned by root, mode 600). The domain in `from` must be verified there.
3. `deploy/cloud/nginx.conf` as the site of its domain (put yours in; it says how to get the certificate), and `sudo systemctl enable --now garita-cloud`.
4. Once your account exists, `signup = false` if you do not want anyone else to sign up.

## Development

The panel is in English and Spanish. Code comments and script messages are in Spanish.

```sh
cargo test                                             # the agent
cargo build && node test/proxy.mjs target/debug/waf
node test/attacks.mjs target/debug/waf                 # attacks and real use: no real request may fall
cd ui && pnpm install && pnpm build && cd ..           # the cloud needs ui/dist
cargo test --features cloud
cargo build --features cloud && node test/cloud.mjs target/debug/waf target/debug/garita-cloud
node test/mcp.mjs target/debug/waf target/debug/garita-cloud
node test/explain.mjs                                  # what the panel says about an attack: its CVE and what it was after
pnpm -C ui dev                                         # panel on :5190, against the cloud on :4510 or WAF_API in ui/.env.local
node test/drain.mjs target/debug/waf                    # restarting without losing a request
node test/handoff.mjs target/debug/waf                  # the same, without a backup in nginx
node test/import.mjs target/debug/waf                   # blocks and trust from another WAF
node test/blaze.mjs …; node test/comparison.mjs …       # how much it detects: docs/measurement.md
node test/lang.mjs                                     # everything the server says has its English translation
waf rule rule.js < cases.jsonl                         # a custom rule
WAF_SSH="ssh -i key.pem user@server" deploy/deploy.sh         # the agent
WAF_SSH="ssh -i key.pem user@server" deploy/cloud/deploy.sh   # the cloud
```

To build for the server from a Mac: `rustup target add x86_64-unknown-linux-musl` (and `aarch64-…` for ARM; it links with Rust's `rust-lld`) and `brew install zig` (it compiles the C parts: QuickJS and ring).

`garita restart` does not cut anyone off: a new process takes over the open ports and starts answering, and the old one leaves when it has nothing left, WebSockets included, 2 minutes at most. Nothing goes uninspected in between, and if the new one does not start, the old one stays. Updating and adding a project do the same.

When that is not possible (the service file changed, or systemd does not allow it: it needs `NotifyAccess=main`, which the installer sets), it restarts the old way: the WAF stops accepting, nginx sends what is new straight to each app, and it restarts once nothing is open. It waits up to 2 minutes and then cuts what is left; `--wait 10m` changes that and `--wait 0` skips it. **While it waits nothing is inspected, and what you closed to some groups is open.** If nginx has no `backup` for some project, it restarts without waiting.

To publish a version: push the tag and run `deploy/release.sh v1.2.3`. It builds the agent for x86_64 and ARM, and creates the release with what the installer downloads.

## Not there yet

- State shared between several instances (today it is the memory and disk of a single machine).

## License

[MIT](LICENSE)
