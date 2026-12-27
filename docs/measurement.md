# How much Garita detects

Measured in December 2026, with the app answering 200 to everything. In Spanish: [`medicion.md`](medicion.md).

**Attacks** = share of attacks rejected. **Real use** = share of good requests rejected by mistake.

| Samples | Profile | Attacks | Real use |
|---|---|---|---|
| [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) (73,924 and 1,040,242) | body | 70.41% → **97.96%** | 6.31%* → **0.087%** |
| | out of the box | 48.98% | |
| [blazehttp](https://github.com/chaitin/blazehttp) (658 and 33,219) | body | 53.50% → **91.19%** | 5.11% → **0.13%** |
| | out of the box | 48.18% → **74.01%** | 4.48% → **0.06%** |
| [GoTestWAF](https://github.com/wallarm/gotestwaf) (249 and 94) | body | 44.18% → **65.86%** | 2.13% → **0%** |

- **Out of the box**: anything suspicious in a body is only logged. That is why it stops far less: half of these attacks travel there.
- **body**: also with "Attacks in the data sent" set to Reject. It is how the others are measured.
- The arrow goes from version 1.11.1 to the next one.
- \* With 1 in 10 real requests; the rest, with all of them.

## Against others

With the WAF Comparison Project samples. The figures of the others were [published by its authors](https://www.openappsec.io/post/best-waf-solutions-in-2026-real-world-comparison), who make open-appsec; they were not measured here.

| WAF | Attacks | Real use | Average |
|---|---|---|---|
| open-appsec, default | 99.56% | 0.99% | 99.3 |
| **Garita**, body | 97.96% | 0.09% | 98.9 |
| F5 NGINX App Protect, default | 91.01% | 2.87% | 94.1 |
| F5 BIG-IP Advanced WAF | 79.04% | 2.89% | 88.1 |
| AWS WAF, managed rules | 79.89% | 6.05% | 86.9 |
| ModSecurity, CRS 4.20 | 92.26% | 18.64% | 86.8 |
| Cloudflare, managed and OWASP | 63.46% | 0.06% | 81.7 |
| Azure WAF, CRS 3.2 | 97.54% | 54.41% | 71.6 |
| Google Cloud Armor | 91.01% | 57.00% | 67.0 |

Average = that of attacks stopped and real use left alone.

## What to know before trusting it

- The rules were improved by looking at the misses in blazehttp and WAF Comparison Project: on attacks nobody has seen it detects less. GoTestWAF is the more independent measure.
- It does not detect MongoDB injection written as loose JavaScript, nor mail injection: most of what is missing in GoTestWAF is that.
- Each sample is a single request from a different IP. Blocks, the limit per minute, bots, reputation and the honeypot are not measured.
- A detector does not replace updating the app or validating what it receives.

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
