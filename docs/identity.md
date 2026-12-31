# Telling the WAF who each session belongs to (guide for an agent)

The WAF sees a token and an IP, but not whose they are. If your app has a route that tells, the WAF asks it and then:

- shows customer, user, role and risk in Stream, Attacks and Traffic, and lets you search by them;
- builds a profile of each user and customer: their IPs, routes, countries, devices and attacks over 30 days;
- lets you block a user or a customer from the panel, whatever IP they use;
- turns on new rules depending on the data you send;
- passes them to custom rules as `request.user` and `request.session`;
- rejects the accounts the app asks to, and limits a customer's requests per minute even across many IPs.

It is optional: without `[identity]` in the project file nothing is asked. (En español: [`identidad.md`](identidad.md).)

## Turning it on

At the **end** of the project file (in TOML, whatever follows falls inside `[identity]`):

```toml
[identity]
path = "/internal/waf/identity"  # on the project's own upstream
token = ["bearer"]               # default
timeout_ms = 1000                # default; from 50 to 5000
```

`token` says where it comes from, in order: the first one present wins. It must be **the same one the app authenticates**, in the same order; otherwise someone sends a decoy and hides their own.

| Value | Where it comes from |
| --- | --- |
| `bearer` | `Authorization: Bearer <token>` |
| `cookie:name` | A cookie |
| `header:name` | A whole header |
| `query:name` | The URL query |

It only works where the WAF is the proxy (`upstream`), not on a static site.

## What the route receives

`POST` with JSON and the `x-waf-secret` header:

```json
{
  "token": "eyJ…",
  "ip": "203.0.113.7",
  "country": "CO",
  "city": "Medellín",
  "vpn": false,
  "tor": false,
  "device": "Celular",
  "bot": null,
  "userAgent": "Mozilla/5.0 …"
}
```

`country`, `city` and `bot` can be `null`. They are all described in [`custom-rules.md`](custom-rules.md).

## What it returns

`200` with JSON, bare or inside `data` (`{ "ok": true, "data": { … } }`):

```json
{
  "found": true,
  "userId": "u_12",
  "userName": "Ana Gómez",
  "customerId": "c_8",
  "customerName": "Store One",
  "role": "admin",
  "staff": false,
  "risk": "low",
  "riskReasons": [],
  "block": null,
  "limitPerMinute": null,
  "ttlSeconds": 300,
  "extra": { "plan": "pro" }
}
```

| Field | Required | What it is |
| --- | --- | --- |
| `found` | yes | `false` if the token opens no session: `{ "found": false }` is enough, with `200` |
| `userId`, `customerId` | at least one | Text or number. `customerId` is the company, business or workspace |
| `userName`, `customerName` | no | Shown in the panel |
| `role` | no | The user's role, as the app calls it |
| `staff` | no | `true` if they belong to the project's team |
| `risk` | no | `low`, `medium` or `high` |
| `riskReasons` | no | Why, in a few words |
| `block` | no | The reason (text) or `true`: the WAF answers 403 |
| `limitPerMinute` | no | Requests per minute for the whole customer (or the user, if there is no customer), adding up its IPs. Over it, 429 |
| `limits` | no | Its own limits, instead of the project's. `{ "requestsPerMinute": 200, "attacksBeforeBlock": 2 }`; `false` removes the cap. With `"parallel": true` it is an integration: see "Simultaneous requests". What is missing stays as in the project |
| `ttlSeconds` | no | How long the answer lasts: 300 by default, 6 hours at most. A `found: false` lasts 1 minute at most |
| `extra` | no | An object with whatever is specific to the project, only for rules |

- `block` closes **every** route, including paying or logging out. If a suspended account must still reach some, do not use `block`: send `extra.suspended` and decide per route in a rule.
- A change (suspending, logging out, raising the risk) reaches the WAF when the answer expires. Lower `ttlSeconds` where it matters. The app is still the one that authenticates.
- Do not send email, phone, balances or anything the WAF does not need. What the panel shows is kept for up to 30 days with the attacks. `extra` is not kept.
- An error is a `500`, never `found: false`.

## The secret

The WAF creates it when it starts with `[identity]`. On the server:

```sh
sudo cat /var/lib/private/waf/identity/<id>.key
```

Put it in the app's environment (for example `WAF_SECRET`), never in the repo. The route must:

1. Compare `x-waf-secret` in constant time and answer `404` or `401` if it does not match. **If `WAF_SECRET` is not set, always reject.**
2. Not require a user session nor have a per-IP limit: every question comes from the WAF.
3. Not count as user activity nor renew their session.
4. Not write the token to the logs.

The WAF answers 404 to anyone asking for that route from outside. The secret is still needed: if the WAF goes down, nginx goes straight to the app.

## How it behaves

- One question per token and IP while the answer lasts. Several requests at once wait for the same one. Tokens are kept as SHA-256, in memory.
- It does not ask without a token, for a blocked IP, on a route that is off, or with the project set to "Do not check".
- **If the route fails or takes too long, the request gets in** without knowing whose it is (`request.session` is `'unknown'`), or with the last thing known. After 3 failures in a row it stops asking for 10 seconds, and the Overview says so.
- To **not let it in** in that case, set `on_failure = "reject"` in the project's file (or Settings › Project): it answers 503, does not use the last thing it knew and does not stop asking. With no token, it still gets in.
- Blocking an IP also keeps out the users seen on it. With `block_reach = "customer"`, the whole customer of whoever used it last.
- **The limit per minute is counted per IP.** With `flood_by = "user"` or `"customer"` (or in Rules › Limit per minute) it is counted per user or per customer, whatever IP they use, also in the limit of each route. Going over it with the rule on "Block" keeps out the account and not its IP. If the app does not send that value the other one is used, and without a valid session it is always counted per IP.
- `limits.requestsPerMinute` is counted per IP (or per whatever `flood_by` says) and, separately, adding up all of its customer's. Going over it is the "Flooding" rule: depending on its mode, it blocks (for 24 hours, unless you change it in Rules › How long a block lasts) or answers 429. `limitPerMinute` is something else: it only answers 429.
- `limits.attacksBeforeBlock` is how many doubtful attacks in an hour block, in the body too. With `false` they are rejected, but neither the IP nor the account gets blocked for them: use it only with your own accounts.
- The first request of each token waits for the answer: the route should take a few milliseconds.
- With the project in `monitor`, everything about accounts only logs. None of it applies to trusted IPs, except "Simultaneous requests".
- With `private = true` the account reaches the rules, but is neither kept nor shown.

## Rules that turn on by themselves

Each one shows up in Rules › Accounts once the app has sent the value it uses. They start as "log only", except the first one, which rejects, and "Simultaneous requests", which comes off. "Account" under "Do not check here" turns them off on a route.

| Rule | Needs | What it does on "Reject" |
| --- | --- | --- |
| What your app asks for | `block` or `limitPerMinute` | 403, or 429 over the limit. Starts rejecting |
| High risk | `risk: "high"` | Rejects |
| One user in several countries | `userId` | Rejects if in the last hour they came from 2 countries or more. VPN and Tor do not count |
| One user from many IPs | `userId` | Rejects over 10 IPs in an hour |
| Simultaneous requests | `userId` or `customerId` | Only on the routes you choose: 429 to the second one until the app answers the first |
| Trying tokens | nothing else | 20 different ones in `Authorization` that open no session and that your app answers with 401 or 403, in 5 minutes: no more get in until those end. The cookie and the URL do not count |

On "Block", the IP is also kept out on that project for 24 hours, unless changed, and its accounts with it (see below).

The same values appear as conditions when creating a custom rule: customer, user, role, risk, staff, session and whatever you send in `extra`.

The numbers in these rules (countries, IPs, tokens) can be changed in Rules, next to each one. Empty goes back to the default.

### Simultaneous requests

Against race conditions: sending ten withdrawals at once so they all see the same balance. It comes off and applies to no route until you choose it in Rules › Accounts.

- The turn belongs to one user on each route, from any IP. On that same sheet it can belong to **the whole customer**, and be **one for all** the chosen routes: that way a payment also makes a withdrawal wait. Reading (`GET`) never waits.
- The turn is released when the app starts answering or, against double taps, the seconds you say after that. With a 503, or if the app does not answer, it is released at once: it was not served.
- Whoever disconnects before the answer does not release it: the app may still be working. No turn lasts more than 60 seconds.
- An integration (`limits.parallel: true`) does not wait those seconds. And on the routes marked "Except integrations" it sends several at once.
- It applies to trusted IPs and accounts too.
- It sends no alerts, unless "Scans too" is on: anyone double taps. Attacks shows which route held the turn.
- Do not use it where your page sends several at once to the same route.
- It helps, but does not replace the lock in your database: if the WAF does not know whose session it is, it does not apply.

## Trusting an account

From Trust › Add customer, or in its profile. That user or customer is never checked or blocked, whatever IP it uses, only on that project.

- It gets in even if its IP is blocked, but not into routes reserved for groups.
- If its session is stolen, whoever uses it is not checked either.
- A blocked user does not get in even if their customer is trusted.

## Blocking an account

From Traffic › Accounts, or by opening a request or an attack that has an account. By user (`userId`) or by customer (`customerId`, with all its people), only on that project.

- The account does not get in from any IP, neither the current ones nor the ones it uses later.
- With "its IPs too", each IP it shows up from is also kept out for a day. In an office or on mobile data that reaches other people. Allowing the account lets those IPs in too.
- **When an IP is blocked** (by a rule or by hand), the users seen on it in the last 30 days are kept out too, from any IP; if your app sends no `userId`, the customer. It lasts as long as that block, and lifting it lets them in. Trusted ones are not affected. In an office or on mobile data it reaches other people: if you do not want that, use "Reject".
- It depends on the route answering: if the session's owner is unknown, the block cannot recognize it. To close it completely, suspend it in the app as well.

## Example (Node and Express)

```js
import { createHash, timingSafeEqual } from 'node:crypto'

const sha = (text) => createHash('sha256').update(text).digest()
const isWaf = (given) => !!process.env.WAF_SECRET && timingSafeEqual(sha(given ?? ''), sha(process.env.WAF_SECRET))

app.post('/internal/waf/identity', express.json(), async (req, res) => {
  if (!isWaf(req.get('x-waf-secret'))) return res.status(404).end()
  const session = await sessionOf(req.body.token) // the same function that authenticates the app
  if (!session) return res.json({ found: false })
  res.json({
    found: true,
    userId: session.user.id,
    userName: session.user.name,
    customerId: session.company.id,
    customerName: session.company.name,
    role: session.user.role,
    ttlSeconds: 300,
    extra: { plan: session.company.plan, suspended: session.company.suspended },
  })
})
```

## In custom rules

```js
// The admin module, only for the team
if (request.path.startsWith('/admin/') && request.session === 'valid' && !request.user.staff) return block('Not on the team')
```

```js
// A high-risk account on a VPN does not withdraw money
if (request.path === '/withdrawals' && request.user?.risk === 'high' && request.vpn) return block('High risk on a VPN')
```

`request.user` is `null` if there is no token, if it opens no session or if the app could not be asked: use `?.` and check `request.session` before rejecting for not knowing.

## Rolling it out

1. Create the route in the app and deploy it (without `WAF_SECRET` it answers 404: no risk).
2. Add `[identity]` to the project file and install it: `deploy/project.sh <id>.toml`. That creates the secret.
3. Put the secret in the app, restart it and test from the server:

   ```sh
   curl -s http://127.0.0.1:<port>/internal/waf/identity -H "x-waf-secret: $WAF_SECRET" -H 'content-type: application/json' -d '{"token":"<a real one>","ip":"203.0.113.7"}'
   ```

4. Open the app with a session and see the customer and user in Stream. Between steps 2 and 3 the Overview warns that sessions cannot be identified: that is normal.

Tests the app must have: no secret, a wrong one, `WAF_SECRET` not set, valid token, expired or revoked token, and blocked user.
