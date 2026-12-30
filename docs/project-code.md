# A project's code (guide for an agent)

A project can bring its own code. It runs around **every** request and can change it: open an encrypted body, count attempts, answer without bothering the app, or reshape the WAF's rejections. To only decide whether something gets in, a [custom rule](custom-rules.md) is enough.

```js
export function onRequest(request) {
  const { total, expiresIn } = memory.ip.add('attempts', 1, 600)
  if (request.path === '/login' && total > 10) return respond(429, { error: `Wait ${expiresIn} seconds` })
}

export function onResponse(request, response) {
  if (response.rule) response.body = bytes(JSON.stringify({ error: 'Not allowed', rule: response.rule }))
}
```

It is a module: export either function, or both. No `async`, `import`, `fetch`, files or timers.

## The order

1. Blocked IP, whose session it is, blocked account, Tor, countries, reputation, bots and limits.
2. **`onRequest`**.
3. Custom rules and attacks, on the body and headers `onRequest` left.
4. The app.
5. **`onResponse`**, with rejections too: there `onRequest` may not have run.

It also runs for trusted IPs and with the project off: otherwise the app would get something it does not understand. It does not run on static sites, on what the honeypot answers, or on an open WebSocket.

## `request`

The same as in a rule (`method`, `url`, `path`, `query`, `headers`, `userAgent`, `ip`, `country`, `city`, `vpn`, `tor`, `device`, `bot`, `user`, `session`; no `data` or `requests`), plus:

| Field | What it is |
| --- | --- |
| `body` | The whole body, or `null` if there is none or it is a file (`multipart`, image, audio, video, `octet-stream`): those go through without being held. Can be changed |
| `headers` | Can be changed, added and deleted. The WAF works out `content-length` |
| `size` | Bytes of the body as it arrived. `0` if there is none; `null` for a file that does not say its size |
| `trusted` | Is its IP or account trusted? |
| `state` | An object for `onResponse`. Only data that fits in JSON |
| `readResponse` | Set it to `true` to receive the response body. Without it, it goes straight through |

`return respond(status, body, headers)` answers right away: neither the rules nor the app run, but `onResponse` does. The body is a string, some `bytes` or an object (sent as JSON).

## `response`

| Field | What it is |
| --- | --- |
| `status`, `headers`, `body` | Can be changed. `body` is `null` without `readResponse`, and always comes when the WAF answered |
| `source` | `'app'` or `'waf'` (also what your `respond` answered) |
| `rule` | Why the WAF rejected it; `null` if it was not a rejection |
| `kind` | The kind of rule: `sqli`, `probe`… |
| `until` | How long the block lasts, in milliseconds. `null` if forever; missing if not blocked |
| `aborted` | `true` if the caller left without waiting. What you change reaches nobody: use it to give back what you had set aside |

`rule` is the rule's id (`union-select`, `tor`, `flood`, `size`…) or one of these:

| | |
| --- | --- |
| `blocked-ip` | The IP is blocked |
| `off` | The route is off (Routes) |
| `blocked-account` | The user or customer is blocked |
| `identity-failed` | Nobody could say whose session it is, and the project rejects in that case |
| `code-failed` | `onRequest` failed, and the project rejects in that case |
| `upstream` | The app did not answer |

## Bodies: `bytes`

A body is not a string: it lives outside JavaScript, so a 10 MB one costs nothing.

- `.text()`, `.json()`, `.isJson()`, `.startsWith(text)`, `.length`
- `.split(text)` and `.slice(from, to)` return more `bytes`
- `.toBase64url()`, `.fromBase64url()`, `.toHex()`
- `bytes(part, part…)` joins strings and `bytes`

## Encryption and secrets

- `crypto.sha256(data)`, `crypto.random(howMany)`
- `crypto.xor(data, 'xoshiro128**', seed)`: the seed is 16 bytes. Doing it twice gives back the original
- `secrets.get('NAME')`: fails if it does not exist

Secrets are set on the server and never leave it: neither the cloud nor the panel sees them. But the code does read them: **whoever can change the code can take them out**.

```sh
sudo garita secret set <project> NAME         # asks for the value
sudo garita secret list <project>
```

## `memory`

What one request keeps is there for the next ones. Custom rules have it too.

| | Whose it is |
| --- | --- |
| `memory.ip` | The IP (in IPv6, its `/64` network) |
| `memory.user` | The session's user. `null` if unknown |
| `memory.client` | The customer, with all its users. `null` if unknown |
| `memory.key('email', value)` | Whatever you define |

| | |
| --- | --- |
| `get(name)` | `undefined` if it does not exist or has expired |
| `set(name, value, seconds)` | Anything that fits in JSON, up to 2 KB |
| `add(name, amount, seconds)` | Adds in one step and returns `{ total, expiresIn }`. The seconds run from the first one: adding does not extend them |
| `delete(name)` | |

- **To count, use `add`**: with `get` and `set`, two requests at once overwrite each other.
- Everything expires, in 30 days at most. 50 variables fit per owner and 200,000 per project; when full, what expires first leaves.
- It is saved every minute and on shutdown: a power cut can lose the last minute. On a `private` project it never reaches the disk.
- Do not keep passwords or tokens: it shows in the panel.

In **Settings → Memory** you look up an owner and delete what is theirs; that is how someone gets unblocked after too many attempts. Or `garita memory <project> 300` and `garita forget <project> key phone 300`.

## Limits

- 50 ms of JavaScript per function and 32 MB. What Rust does (opening, encrypting, splitting) does not count, up to 2 seconds.
- 64 KB of code. The whole body fits up to the project's largest size, or 32 MB if it has none (more is a `413`); the response, up to 64 MB.
- With `readResponse` the app is asked not to compress.

## If it fails

An error, or taking too long, depends on the project (**Settings → Project → If something fails**, or `on_failure` in its file):

| | `pass` (normal) | `reject` |
| --- | --- | --- |
| `onRequest` | The original goes on, unchanged | `503`, rule `code-failed` |
| `onResponse` | The original goes out | `502`: the app may have done the work already |
| Unknown whose session it is | Goes on | `503`, rule `identity-failed` |

If the code opens what the app receives, use `reject`: with `pass`, an unopened body would get in unchecked.

## Installing it

In the panel, **Settings → Code**: only the server's owner, with two-step verification. Every change stays in the **Audit log**, with who made it and the lines before and after; how long each function takes, in **Rules → Performance**. Or on the server:

```sh
sudo garita script <project> code.js          # checks it is well written and installs it
sudo garita script <project> off
```

It applies from the next request, without a restart. Try it first on a project that is not production.

## Letting the app know it came through the WAF

With `sign = true` in its file, the WAF sends the app `x-waf-secret` on every request (the same one as in [`identity.md`](identity.md)) and removes any `x-waf-…` coming from outside. The app can reject whatever does not carry it.
