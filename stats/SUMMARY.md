# Key & Certificate Ecosystem Statistics

Compiled automatically from all tracked public keys, JWKS endpoints, and X.509 certificate bundles in [`keys/`](../keys).

## Overview

- **Watched Endpoints**: 69 / 69 across **42 vendors/agencies**
- **Total Key & Certificate Files**: 398 (**365** unique cryptographic public keys by SPKI SHA-256)
  - X.509 Certificates (`*.crt.pem`): **166** (41.71%)
  - Bare JWK Public Keys (`*.jwk.json`): **222** (55.78%)
  - Bare PEM Public Keys (`*.pub.pem`): **10** (2.51%)

## Longitudinal Trends Over Time

Each row records a snapshot whenever any watched endpoint adds or modifies keys/certificates (full time-series in [`history.jsonl`](./history.jsonl) and [`history.csv`](./history.csv)):

| Snapshot (UTC) | Total | Certs | RSA | ECC | EdDSA | XDH | PQM | RSA-2048 | RSA-3072 | RSA-4096 | ECC-256 | ECC-384 | Leaf Med. Validity | CA Med. Validity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-06T01:27:47Z` | 397 | 166 | 318 (80.1%) | 74 (18.64%) | 4 (1.01%) | 1 (0.25%) | 0 (0.0%) | 268 | 1 | 44 | 56 | 18 | 369.0d | 2192.0d |
| `2026-12-06T01:44:24Z` | 398 | 166 | 318 (79.9%) | 75 (18.84%) | 4 (1.01%) | 1 (0.25%) | 0 (0.0%) | 268 | 1 | 44 | 57 | 18 | 369.0d | 2192.0d |

> **Latest Delta (`2026-12-06T01:27:47Z` -> `2026-12-06T01:44:24Z`)**: Total artifacts: **+1**, ECC keys: **+1**, ECC P-256: **+1**

## Key Algorithm Families

| Algorithm Family | Count | Share (%) |
| :--- | ---: | ---: |
| `rsa` | 318 | 79.9% |
| `ecc` | 75 | 18.84% |
| `eddsa` | 4 | 1.01% |
| `xdh` | 1 | 0.25% |

## Key Types, Bit Sizes & Curves

| Key Type & Size / Curve | Count | Share (%) |
| :--- | ---: | ---: |
| `rsa | 2048 bits` | 268 | 67.34% |
| `ecc | 256 bits (curve: secp256r1 / P-256)` | 56 | 14.07% |
| `rsa | 4096 bits` | 44 | 11.06% |
| `ecc | 384 bits (curve: secp384r1 / P-384)` | 18 | 4.52% |
| `rsa | 1024 bits` | 5 | 1.26% |
| `eddsa (Ed25519) | 256 bits` | 4 | 1.01% |
| `ecc | 256 bits (curve: secp256k1)` | 1 | 0.25% |
| `rsa | 3072 bits` | 1 | 0.25% |
| `xdh (X25519) | 256 bits` | 1 | 0.25% |

## X.509 Certificate Validity Windows

| Cohort | Certificates | Min (days) | P25 (days) | Median (days) | Mean (days) | P75 (days) | Max (days) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **All Certificates** | 166 | 181.0 | 1826.0 | **2191.0** | 3172.88 | 3650.0 | 10958.0 |
| **Leaf / Signing (`Is CA: false`)** | 19 | 199.0 | 365.0 | **369.0** | 988.11 | 730.01 | 3650.0 |
| **CA Certificates (`Is CA: true`)** | 116 | 181.0 | 2191.0 | **2192.0** | 3978.86 | 6494.0 | 10958.0 |

### Validity Window Buckets

| Validity Window | Certificates | Share (%) |
| :--- | ---: | ---: |
| <= 30 days | 0 | 0.0% |
| 31 - 90 days | 0 | 0.0% |
| 91 - 365 days (<= 1 yr) | 20 | 12.05% |
| 1 - 3 years | 16 | 9.64% |
| 3 - 7 years | 76 | 45.78% |
| 7 - 15 years | 23 | 13.86% |
| > 15 years | 31 | 18.67% |

### X.509 Signature Algorithms

| Signature Algorithm | Certificates | Share (%) |
| :--- | ---: | ---: |
| `sha256WithRSAEncryption` | 86 | 51.81% |
| `sha384WithRSAEncryption` | 51 | 30.72% |
| `ecdsa-with-SHA384` | 19 | 11.45% |
| `sha1WithRSAEncryption` | 8 | 4.82% |
| `ecdsa-with-SHA256` | 2 | 1.2% |

## Sector Comparison (Commercial vs US Gov vs US Mil)

| Sector | Endpoints | Total Keys/Certs | Certs | Top Key Types & Sizes | Median Cert Validity |
| :--- | ---: | ---: | ---: | :--- | ---: |
| **Commercial / Cloud / AI** | 54 | 292 | 69 | `rsa | 2048 bits` (203), `ecc | 256 bits (curve: secp256r1 / P-256)` (54), `rsa | 4096 bits` (14) | 1826.0 days |
| **US Government (.gov)** | 12 | 31 | 22 | `rsa | 2048 bits` (18), `rsa | 4096 bits` (11), `ecc | 256 bits (curve: secp256r1 / P-256)` (1) | 3265.0 days |
| **US Military / DoD (.mil)** | 3 | 75 | 75 | `rsa | 2048 bits` (47), `rsa | 4096 bits` (19), `ecc | 384 bits (curve: secp384r1 / P-384)` (8) | 2191.0 days |

## Breakdown by Vendor / Agency

| Vendor / Agency | Endpoints | Keys & Certs | Certs | Key Types & Sizes | Median Cert Validity |
| :--- | ---: | ---: | ---: | :--- | ---: |
| **Adobe** | 1 | 11 | 0 | `rsa | 2048 bits` | — |
| **Amazon** | 2 | 86 | 0 | `rsa | 2048 bits` | — |
| **Anthropic** | 1 | 2 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **Apple** | 1 | 3 | 0 | `rsa | 2048 bits` | — |
| **Atlassian** | 1 | 7 | 7 | `rsa | 2048 bits` | 730.0d |
| **Buildkite** | 1 | 1 | 1 | `rsa | 2048 bits` | 730.0d |
| **Cisco** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **Discord** | 1 | 1 | 0 | `rsa | 4096 bits` | — |
| **Epic Games** | 1 | 2 | 0 | `rsa | 4096 bits`, `rsa | 2048 bits` | — |
| **GitHub** | 4 | 9 | 4 | `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | 2190.0d |
| **GitLab** | 1 | 3 | 0 | `rsa | 2048 bits`, `rsa | 4096 bits` | — |
| **Globus (DOE / NSF)** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Google** | 12 | 53 | 29 | `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)`, `ecc | 384 bits (curve: secp384r1 / P-384)` | 8760.0d |
| **HashiCorp** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Hugging Face** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **ID.me** | 1 | 3 | 3 | `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | 199.0d |
| **Intuit** | 1 | 2 | 0 | `rsa | 2048 bits`, `rsa | 1024 bits` | — |
| **Kakao** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **LINE** | 1 | 20 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **LinkedIn** | 1 | 1 | 0 | `rsa | 4096 bits` | — |
| **Meta** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **Microsoft** | 4 | 21 | 21 | `rsa | 2048 bits` | 1826.0d |
| **OpenAI** | 2 | 7 | 2 | `rsa | 2048 bits`, `eddsa (Ed25519) | 256 bits` | 3650.0d |
| **PayPal** | 1 | 27 | 2 | `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)`, `xdh (X25519) | 256 bits` | 547.5d |
| **Roblox** | 1 | 1 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **Salesforce** | 1 | 3 | 0 | `rsa | 4096 bits` | — |
| **Shopify** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Sigstore** | 3 | 5 | 2 | `ecc | 384 bits (curve: secp384r1 / P-384)`, `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | 3555.87d |
| **Slack** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Spotify** | 1 | 3 | 0 | `rsa | 2048 bits` | — |
| **Telegram** | 1 | 4 | 0 | `rsa | 2048 bits`, `eddsa (Ed25519) | 256 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **US CMS (Medicare / HealthCare.gov)** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **US Dept. of Defense (DISA)** | 3 | 75 | 75 | `rsa | 2048 bits`, `rsa | 4096 bits`, `ecc | 384 bits (curve: secp384r1 / P-384)` | 2191.0d |
| **US Dept. of Veterans Affairs** | 2 | 3 | 0 | `rsa | 2048 bits` | — |
| **US Federal PKI (FPKI)** | 3 | 17 | 17 | `rsa | 4096 bits`, `rsa | 2048 bits`, `rsa | 3072 bits` | 3458.04d |
| **US GSA (Cloud.gov)** | 1 | 2 | 1 | `rsa | 2048 bits` | 365.0d |
| **US GSA (Login.gov)** | 2 | 2 | 0 | `rsa | 2048 bits` | — |
| **US NIH** | 1 | 1 | 1 | `rsa | 2048 bits` | 1825.0d |
| **Vercel** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **Xero** | 1 | 1 | 1 | `rsa | 2048 bits` | 852.02d |
| **Yahoo** | 1 | 6 | 0 | `rsa | 1024 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **Zoom** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
