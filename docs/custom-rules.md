# Writing a custom WAF rule (guide for an agent)

A rule is **the body of a JavaScript function**. It runs on every request to the project, before it reaches the app. It receives `request` and may return a decision; if it returns nothing, the request goes on.

```js
// The admin panel only opens from the US
if (request.path.startsWith('/admin') && request.country !== 'US') {
  return block('Admin from ' + request.country)
}
```

Do not write `function`, `export` or `import`: only the body.

## What it can return

| | What happens |
| --- | --- |
| nothing | Goes on its way |
| `return log('reason')` | Gets in, and shows in Attacks |
| `return block('reason')` | Rejected (403). `return true` is the same, without a reason |
| `return ban('reason')` | Rejected, and its IP is blocked on **every** project, for a day or more |

You must use `return`: `block('x')` without `return` does nothing. The reason is shown in the panel: keep it short, and never include passwords, tokens or personal data.

## What `request` holds

| Field | Type | Example and caveat |
| --- | --- | --- |
| `method` | text | `'POST'` |
| `path` | text | `'/v1/payments/8821'`, without the query and exactly as it arrived (not decoded) |
| `url` | text | `'/v1/payments?id=3'` |
| `query` | object | `request.query.id`. Already decoded, always text. If repeated, the last one wins |
| `headers` | object | Lowercase names: `request.headers['x-api-key']`. A missing one is `undefined` |
| `body` | text or `null` | The first 64 KB. `null` if there is none, if it is a file or if the site is static |
| `data` | object or `null` | The parsed body (JSON or form). `null` if it could not be read: use `request.data?.amount` |
| `ip` | text | `'190.1.2.3'`; for IPv6, its `/64` network |
| `country` | text or `null` | Two letters: `'CO'`. `null` or `''` if unknown |
| `city` | text or `null` | `'Medellín'` |
| `vpn`, `tor` | true or false | It is on the public lists |
| `device` | text | Always one of these Spanish values: `'Celular'` (phone), `'Computador'` (computer), `'Bots'` or `'Programas'` (scripts: curl, Python…) |
| `userAgent` | text | Claimed by the visitor: it can be faked |
| `bot` | text or `null` | `'bot-automated'`, `'bot-fake'`, `'bot-crawler'`, `'bot-program'` or `'bot-odd'` |
| `requests` | number | How many that IP has made this minute, including this one |
| `user` | object or `null` | The account, if the project has `[identity]` ([`identity.md`](identity.md)): `userId`, `userName`, `customerId`, `customerName` (ids are always text), `role`, `staff`, `risk`, `riskReasons` and `extra`. Use `request.user?.customerId`. When using "Test" in the panel, without `extra` |
| `session` | text or `null` | `'valid'`, `'invalid'` (the token opens no session), `'unknown'` (it could not be asked) or `null` without a token |

It is read-only. It is modern JavaScript (QuickJS), but there is **no** `fetch`, `require`, `setTimeout`, `console`, or files. Date: `new Date()` (UTC).

The only thing that carries over between requests is `memory` (per IP, user, customer or a key of yours, always with an expiry): `memory.ip.add('attempts', 1, 600).total`. How to use it: [`project-code.md`](project-code.md#memory). "Test" uses an empty memory and does not change the real one.

To change the request or the response, and not just decide whether it gets in, there is the [project's code](project-code.md).

## Limits

- 10 ms and 16 MB for all the rules of a request, 20,000 characters per rule and 50 rules per project.
- If the rule fails or takes too long, **the request gets in** and the panel warns you. A rule never takes the site down.
- A rule that mentions `body` or `data` runs once the body has arrived; the others, before. Do not mention them if you do not use them.
- They do not run for trusted IPs or accounts, unless "Trusted ones too" is on (`trusted: true`), IPs already blocked, or routes that have "Custom rule" under Exceptions.
- Avoid regular expressions with nested repetition, such as `(a+)+`.

## How to do it well

1. **Understand the case.** Which route, which value and who should get in. If any of this is missing, ask.
2. **Check whether it already exists.** By country, bots, VPN, limit per minute, turning a route off or letting in only one group: that is already in Rules, Routes and Trust. Do not write it in code.
3. **Start with the route**, so nothing else is touched: `if (request.path !== '/payments') return`.
4. **Compare exactly.** `=== '/payments'` or `startsWith('/payments/')`; `includes('payments')` also catches `/help/online-payments`.
5. **When in doubt, let it in.** An unknown country, or a value that is missing or of another type, is not an attack.
6. **Test it** with cases it must stop and, above all, with those it must let in.
7. **Save it in `monitor`** (log only). Move it to `block` once what shows in Attacks is what you expected, and only if whoever asked for it agrees.
8. `ban` is for the unmistakable: there may be a whole office behind one IP.

## Testing it without touching anything

One line per case. Whatever you leave out takes normal values. `expect` is `pass`, `log`, `block` or `ban`.

```sh
cat > cases.jsonl <<'END'
{"expect":"block","method":"POST","url":"/payments","body":"{\"amount\":90000}","headers":{"content-type":"application/json"}}
{"expect":"pass","method":"POST","url":"/payments","body":"{\"amount\":20}","headers":{"content-type":"application/json"}}
{"expect":"pass","url":"/help/online-payments"}
END
waf rule rule.js < cases.jsonl
```

It says what it answered in each case, and ends with an error if any did not give what was expected or if the code does not compile.

## Installing it

**In the panel:** Rules › New rule › Code. "Test" runs it against the last 1,000 real requests (without headers or body: those are not kept).

**Through the API**, if you were given a session token. Everything is `POST` with JSON and `Authorization: Bearer <token>`, at `https://<panel domain>/waf/api/<action>`:

| Action | Send | Returns |
| --- | --- | --- |
| `login` | `{user, password}` | `{token}` |
| `apps` | `{}` | `{apps: [{id, name, …}]}` |
| `rules` | `{app}` | `{custom: [{id, name, code, mode, count, failing}], …}` |
| `try-custom` | `{app, code}` | `{total, count, hits, faults, last}`, or `{fault: {message, line}}` if it does not compile |
| `set-custom` | `{app, name, code, conditions: null, mode: "monitor"}`; with `id`, changes that one | `{id}` or `{fault}` |
| `remove-custom` | `{app, id}` | `{}` |

`mode`: `block` (does what it says), `deny` (the same, but `ban` only rejects), `monitor` (never rejects, only logs) or `off`. Always check `fault`: it comes with code 200. When changing a rule, also send its `name` and `mode`. Keep a copy of `code` before changing it: there is no history. Never write the password or the token in a file or a message.

After installing it, look at `failing` in `rules`: it tells you whether it is failing and on which line.

## Examples

```js
// Require a key on an integration route
if (!request.path.startsWith('/integration/')) return
if (request.headers['x-key'] !== 'the-agreed-value') return block('No key')
```

```js
// An impossible value in a payment
if (request.method !== 'POST' || request.path !== '/payments') return
const amount = Number(request.data?.amount)
if (amount > 50_000) return block('Amount: ' + amount)
```

```js
// A webhook only from its sender. Even better: a group in Trust
const theirs = ['203.0.113.10', '203.0.113.11']
if (request.path === '/webhooks/bank' && !theirs.includes(request.ip)) return block('Webhook from another IP')
```

```js
// A script going fast on the sign-in
if (request.path === '/login' && request.device === 'Programas' && request.requests > 10) {
  return block('Script on the login')
}
```

```js
// A heavy report, only during office hours (UTC-5)
if (!request.path.startsWith('/reports/heavy')) return
const hour = (new Date().getUTCHours() + 19) % 24
if (hour < 7 || hour >= 19) return block('Outside office hours')
```

## What to deliver

The code, the cases you tested it with and their results, which mode it was left in, and who it could affect by mistake.
