# How much Garita detects

Measured in December 2026, with the app answering 200 to everything. In Spanish: [`medicion.md`](medicion.md).

**Attacks** = share of attacks rejected. **Real use** = share of good requests rejected by mistake.

| Samples | Profile | Attacks | Real use |
|---|---|---|---|
| [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) (73,924 and 1,040,242) | out of the box | 48.98% → **99.88%** | **0.080%** |
| | body | 97.96% → **99.88%** | 0.087% → **0.080%** |
| [blazehttp](https://github.com/chaitin/blazehttp) (658 and 33,219) | out of the box | 74.01% → **96.66%** | 0.06% → **0.14%** |
| | body | 91.19% → **96.66%** | 0.13% → **0.14%** |
| [GoTestWAF](https://github.com/wallarm/gotestwaf)\* (668 and 141) | body | 64.67% → **97.75%** | 0% → **0%** |

- **Out of the box**: a new project, untouched. Anything suspicious in a body is rejected without blocking the IP. It used to be only logged, and projects that already existed stay that way until you change it.
- **body**: with "Attacks in the data sent" on Reject. It is how the others are measured and, from now on, the same as out of the box.
- The arrow goes from version 1.21.0 to the next one.
- \* Its own payloads, encodings and places, sent with a program of ours: it is not the figure GoTestWAF gives.

## Against others

With the WAF Comparison Project samples. The figures of the others were [published by its authors](https://www.openappsec.io/post/best-waf-solutions-in-2026-real-world-comparison), who make open-appsec; they were not measured here.

| WAF | Attacks | Real use | Average |
|---|---|---|---|
| **Garita**, out of the box | 99.88% | 0.08% | 99.9 |
| open-appsec, default | 99.56% | 0.99% | 99.3 |
| F5 NGINX App Protect, default | 91.01% | 2.87% | 94.1 |
| F5 BIG-IP Advanced WAF | 79.04% | 2.89% | 88.1 |
| AWS WAF, managed rules | 79.89% | 6.05% | 86.9 |
| ModSecurity, CRS 4.20 | 92.26% | 18.64% | 86.8 |
| Cloudflare, managed and OWASP | 63.46% | 0.06% | 81.7 |
| Azure WAF, CRS 3.2 | 97.54% | 54.41% | 71.6 |
| Google Cloud Armor | 91.01% | 57.00% | 67.0 |

Average = that of attacks stopped and real use left alone.

## What to know before trusting it

- The rules were improved by looking at the misses in these same samples: on attacks nobody has seen it detects less. The first time GoTestWAF was measured, before looking at its misses, it stopped 77.10%: that is the closest figure to the unknown.
- Each sample is a single request from a different IP. Blocks, the limit per minute, bots, reputation and the honeypot are not measured.
- A detector does not replace updating the app or validating what it receives.

## Known flaws and real scans

`node test/cves.mjs <binary>` sends the request of every flaw in `/cve` to an app that does have the program, the scans caught by honeypots, and the normal use of those programs. Each flaw that gets through says why: it looks the same as normal use, and updating is what fixes it.

- What could belong to the app (`MAYBE` in `src/rules.rs`) only counts if the app says it does not exist.
- `known-address`, `known-flaw` and `known-header` start by only logging.

## Run it again

The samples are not in this repo.

```sh
cargo build --release
git clone --depth 1 https://github.com/chaitin/blazehttp /tmp/blazehttp
node test/blaze.mjs target/release/waf /tmp/blazehttp/testcases cuerpo detail.json
node test/comparison.mjs target/release/waf cuerpo 5700 1 passed.json <samples>/Malicious/*.json
WANT=stop node test/comparison.mjs target/release/waf cuerpo 5700 0.1 stopped.json <samples>/Legitimate/*.json
```

`detail.json` says which rule acted on each one. When changing a rule:

1. Something new comes from a family of attacks, not from a single sample.
2. No real-use case in `node test/attacks.mjs` may fall.
3. `cargo test --release --lib cuanto_tarda -- --ignored --nocapture` says which rules weigh the most.
