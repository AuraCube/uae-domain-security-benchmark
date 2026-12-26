# UAE & GCC Corporate Domain Security Posture Benchmark + Passive CLI

[![License: MIT + CC BY 4.0](https://img.shields.io/badge/License-MIT%20%2F%20CC%20BY%204.0-06B6D4.svg)](./LICENSE)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18.0.0-10B981.svg)](https://nodejs.org)

Open anonymized research dataset (CC BY 4.0) and zero-dependency Node.js CLI (MIT) measuring passive email anti-spoofing and transport security posture (`SPF`, `DMARC`, `CAA`, `MX`, and `TLS 1.3`) across 36 major UAE and GCC corporate domains across 6 sectors.

- **Interactive Research Report:** https://auracube.tech/research/uae-domain-security-benchmark
- **Free Online Domain Security Posture Grader (No Login):** https://auracube.tech/tools/domain-security-grader
- **Enterprise Continuous Cyber Defense & Compliance:** https://noctshear.auracube.tech

---

## Key Benchmark Findings (N = 36 Anonymized UAE & GCC Domains)

All measurements use strictly passive public DNS queries and standard HTTPS/TLS ClientHello handshakes (`<= 2 req/sec`). Individual company names and domain scores are never published.

| Metric | Count | Percentage |
| :--- | :---: | :---: |
| Valid single SPF record | 35 / 36 | **97.2%** |
| Strict SPF hardfail (`-all`) | 28 / 36 | **77.8%** |
| Permissive or misconfigured SPF (`~all` / error) | 8 / 36 | **22.2%** |
| DMARC record present | 35 / 36 | **97.2%** |
| Strict DMARC enforcement (`p=reject`) | 24 / 36 | **66.7%** |
| DNS CAA certificate authority pinning | 6 / 36 | **16.7%** |
| TLS 1.3 negotiated on HTTPS handshake | 28 / 36 | **77.8%** |
| Overall A or A+ posture (`>= 85/100`) | 16 / 36 | **44.4%** |

### Sector Breakdown (Anonymized Aggregates)

| Sector | Sample | DMARC `p=reject` | DNS CAA | TLS 1.3 | Mean Score |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Banking & Financial Services | 7 | 100.0% | 0.0% | 42.9% | 76.9 |
| Telecoms & Technology | 5 | 60.0% | 20.0% | 80.0% | 77.6 |
| Aviation & Logistics | 6 | 33.3% | 0.0% | 100.0% | 75.8 |
| Energy & Utilities | 6 | 50.0% | 16.7% | 66.7% | 75.7 |
| Real Estate, Retail & Hospitality | 6 | 83.3% | 33.3% | 100.0% | 87.2 |
| Industrial, Healthcare & Conglomerates | 6 | 66.7% | 33.3% | 83.3% | 76.3 |

---

## Check Your Own Domain Locally (Zero Dependencies)

```bash
node ./bin/check-domain.mjs auracube.tech
node ./bin/check-domain.mjs auracube.tech --json
```

### Programmatic API

```js
import { gradeDomain } from '@auracube/domain-security-benchmark';

const report = await gradeDomain('auracube.tech');
console.log(report.grade, report.score, report.dmarc.policy);
```

### Scoring Rubric (100 Points)

- **DMARC (35 pts):** `p=reject` (32) or `p=quarantine` (24) or `p=none` (10), plus +3 pts for `rua=mailto:` aggregate reporting.
- **SPF (25 pts):** Single valid SPF record within the 10 DNS lookup limit with strict `-all` (25), softfail `~all` (18), or permissive/duplicate fallback.
- **TLS (25 pts):** Valid trusted certificate chain + TLS 1.3 negotiated (25), valid cert on TLS 1.2 (18).
- **DNS CAA (15 pts):** Explicit CAA records restricting authorized certificate authorities (15).

---

## Open Dataset Files (CC BY 4.0)

- [`data/uae-domain-security-benchmark.json`](./data/uae-domain-security-benchmark.json)
- [`data/benchmark-summary.csv`](./data/benchmark-summary.csv)

### Citation

```markdown
Source: [AuraCube UAE & GCC Corporate Domain Security Posture Benchmark](https://auracube.tech/research/uae-domain-security-benchmark) (CC BY 4.0).
```

---

## Related Open-Source Libraries & Free UAE Utilities

- [AuraCube/uae-vat-iban](https://github.com/AuraCube/uae-vat-iban) — Zero-dependency TypeScript/JavaScript UAE TRN, IBAN & 5% VAT validator
- [AuraCube/laravel-uae-compliance](https://github.com/AuraCube/laravel-uae-compliance) — Laravel 11/12/13 UAE TRN, IBAN & integer-fils 5% VAT rules
- [AuraCube/auracube-pqc](https://github.com/AuraCube/auracube-pqc) — Pure-Rust NIST FIPS 203/204/205 post-quantum cryptography library
- [Free UAE Tools Hub](https://auracube.tech/tools) — Domain Security Grader, TRN/IBAN/VAT Validator, WhatsApp Quote Link Generator, and Site Handover Readiness Calculator

Built in Dubai by [AuraCube Information Technology Services L.L.C.](https://auracube.tech).
