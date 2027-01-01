# Key & Certificate Ecosystem Statistics

Compiled automatically from all tracked public keys, JWKS endpoints, and X.509 certificate bundles in [`keys/`](../keys).

## Overview

- **Watched Endpoints**: 96 / 96 across **75 vendors/agencies**
- **Total Key & Certificate Files**: 466 (**463** unique cryptographic public keys by SPKI SHA-256)
  - X.509 Certificates (`*.crt.pem`): **170** (36.48%)
  - Bare JWK Public Keys (`*.jwk.json`): **291** (62.45%)
  - Bare PEM Public Keys (`*.pub.pem`): **5** (1.07%)

## Longitudinal Trends Over Time

Each row records a snapshot whenever any watched endpoint adds or modifies keys/certificates (full time-series in [`history.jsonl`](./history.jsonl) and [`history.csv`](./history.csv)):

| Snapshot (UTC) | Total | Certs | RSA | ECC | EdDSA | XDH | PQM | RSA-2048 | RSA-3072 | RSA-4096 | ECC-256 | ECC-384 | Leaf Med. Validity | CA Med. Validity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-22T12:01:41Z` | 466 | 171 | 364 (78.11%) | 88 (18.88%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 60 | 61 | 23 | 730.0d | 2192.0d |
| `2026-12-22T19:36:41Z` | 466 | 171 | 364 (78.11%) | 88 (18.88%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 290 | 8 | 61 | 61 | 23 | 730.0d | 2192.0d |
| `2026-12-22T23:57:16Z` | 465 | 171 | 363 (78.06%) | 88 (18.92%) | 9 (1.94%) | 5 (1.08%) | 0 (0.0%) | 290 | 8 | 60 | 61 | 23 | 730.0d | 2192.0d |
| `2026-12-23T06:29:05Z` | 467 | 172 | 365 (78.16%) | 88 (18.84%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 61 | 61 | 23 | 730.0d | 2192.0d |
| `2026-12-24T00:45:10Z` | 468 | 173 | 366 (78.21%) | 88 (18.8%) | 9 (1.92%) | 5 (1.07%) | 0 (0.0%) | 292 | 8 | 61 | 61 | 23 | 730.0d | 2192.0d |
| `2026-12-24T07:50:01Z` | 467 | 172 | 365 (78.16%) | 88 (18.84%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 61 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-24T15:54:17Z` | 466 | 172 | 364 (78.11%) | 88 (18.88%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 60 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-24T21:27:53Z` | 466 | 171 | 364 (78.11%) | 88 (18.88%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 290 | 8 | 61 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-25T16:49:35Z` | 466 | 171 | 364 (78.11%) | 88 (18.88%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 60 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-25T22:10:09Z` | 466 | 171 | 364 (78.11%) | 88 (18.88%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 290 | 8 | 61 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-27T06:27:49Z` | 467 | 171 | 365 (78.16%) | 88 (18.84%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 61 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-27T13:55:15Z` | 466 | 171 | 364 (78.11%) | 88 (18.88%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 60 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-27T23:12:52Z` | 467 | 171 | 365 (78.16%) | 88 (18.84%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 61 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-28T12:21:24Z` | 466 | 171 | 364 (78.11%) | 88 (18.88%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 60 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-28T22:56:20Z` | 467 | 171 | 365 (78.16%) | 88 (18.84%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 61 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-29T13:55:11Z` | 468 | 171 | 366 (78.21%) | 88 (18.8%) | 9 (1.92%) | 5 (1.07%) | 0 (0.0%) | 292 | 8 | 61 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-29T21:30:06Z` | 467 | 171 | 365 (78.16%) | 88 (18.84%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 292 | 8 | 60 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-30T02:11:04Z` | 467 | 171 | 365 (78.16%) | 88 (18.84%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 61 | 61 | 23 | 563.5d | 2192.0d |
| `2026-12-30T17:58:14Z` | 466 | 170 | 365 (78.33%) | 87 (18.67%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 291 | 8 | 61 | 60 | 23 | 563.5d | 2192.0d |
| `2026-12-30T23:58:46Z` | 466 | 171 | 365 (78.33%) | 87 (18.67%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 292 | 8 | 60 | 60 | 23 | 563.5d | 2192.0d |
| `2026-12-31T07:14:35Z` | 467 | 171 | 366 (78.37%) | 87 (18.63%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 292 | 8 | 61 | 60 | 23 | 563.5d | 2192.0d |
| `2026-12-31T15:41:51Z` | 466 | 171 | 365 (78.33%) | 87 (18.67%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 292 | 8 | 60 | 60 | 23 | 563.5d | 2192.0d |
| `2026-12-31T22:09:00Z` | 467 | 171 | 366 (78.37%) | 87 (18.63%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 292 | 8 | 61 | 60 | 23 | 563.5d | 2192.0d |
| `2027-01-01T03:10:50Z` | 467 | 170 | 366 (78.37%) | 87 (18.63%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 292 | 8 | 61 | 60 | 23 | 563.5d | 2192.0d |
| `2027-01-01T11:47:04Z` | 466 | 170 | 365 (78.33%) | 87 (18.67%) | 9 (1.93%) | 5 (1.07%) | 0 (0.0%) | 292 | 8 | 60 | 60 | 23 | 563.5d | 2192.0d |

> **Latest Delta (`2027-01-01T03:10:50Z` -> `2027-01-01T11:47:04Z`)**: Total artifacts: **-1**, RSA keys: **-1**, RSA-4096: **-1**

## Key Algorithm Families

| Algorithm Family | Count | Share (%) |
| :--- | ---: | ---: |
| `rsa` | 365 | 78.33% |
| `ecc` | 87 | 18.67% |
| `eddsa` | 9 | 1.93% |
| `xdh` | 5 | 1.07% |

## Key Types, Bit Sizes & Curves

| Key Type & Size / Curve | Count | Share (%) |
| :--- | ---: | ---: |
| `rsa | 2048 bits` | 292 | 62.66% |
| `rsa | 4096 bits` | 60 | 12.88% |
| `ecc | 256 bits (curve: secp256r1 / P-256)` | 59 | 12.66% |
| `ecc | 384 bits (curve: secp384r1 / P-384)` | 23 | 4.94% |
| `rsa | 3072 bits` | 8 | 1.72% |
| `eddsa (Ed25519) | 256 bits` | 7 | 1.5% |
| `rsa | 1024 bits` | 5 | 1.07% |
| `ecc | 521 bits (curve: secp521r1 / P-521)` | 4 | 0.86% |
| `xdh (X25519) | 256 bits` | 3 | 0.64% |
| `eddsa (Ed448) | 456 bits` | 2 | 0.43% |
| `xdh (X448) | 448 bits` | 2 | 0.43% |
| `ecc | 256 bits (curve: secp256k1)` | 1 | 0.21% |

## X.509 Certificate Validity Windows

| Cohort | Certificates | Min (days) | P25 (days) | Median (days) | Mean (days) | P75 (days) | Max (days) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **All Certificates** | 170 | 181.0 | 1425.97 | **2192.0** | 3355.15 | 3652.75 | 32872.0 |
| **Leaf / Signing (`Is CA: false`)** | 22 | 199.0 | 365.0 | **563.5** | 854.95 | 821.52 | 3650.0 |
| **CA Certificates (`Is CA: true`)** | 120 | 181.0 | 2191.0 | **2192.0** | 3856.87 | 5000.0 | 10958.0 |

### Validity Window Buckets

| Validity Window | Certificates | Share (%) |
| :--- | ---: | ---: |
| <= 30 days | 0 | 0.0% |
| 31 - 90 days | 0 | 0.0% |
| 91 - 365 days (<= 1 yr) | 21 | 12.35% |
| 1 - 3 years | 18 | 10.59% |
| 3 - 7 years | 65 | 38.24% |
| 7 - 15 years | 36 | 21.18% |
| > 15 years | 30 | 17.65% |

### X.509 Signature Algorithms

| Signature Algorithm | Certificates | Share (%) |
| :--- | ---: | ---: |
| `sha256WithRSAEncryption` | 91 | 53.53% |
| `sha384WithRSAEncryption` | 49 | 28.82% |
| `ecdsa-with-SHA384` | 19 | 11.18% |
| `sha1WithRSAEncryption` | 9 | 5.29% |
| `ecdsa-with-SHA256` | 1 | 0.59% |
| `rsassaPss` | 1 | 0.59% |

## Sector Comparison (Commercial vs US Gov/Mil vs International Gov)

| Sector | Endpoints | Total Keys/Certs | Certs | Top Key Types & Sizes | Median Cert Validity |
| :--- | ---: | ---: | ---: | :--- | ---: |
| **Commercial / Cloud / AI** | 70 | 320 | 68 | `rsa | 2048 bits` (222), `ecc | 256 bits (curve: secp256r1 / P-256)` (48), `rsa | 4096 bits` (27) | 3650.0 days |
| **US Government (.gov)** | 11 | 31 | 23 | `rsa | 2048 bits` (17), `rsa | 4096 bits` (12), `ecc | 256 bits (curve: secp256r1 / P-256)` (1) | 3339.04 days |
| **US Military / DoD (.mil)** | 3 | 72 | 72 | `rsa | 2048 bits` (46), `rsa | 4096 bits` (17), `ecc | 384 bits (curve: secp384r1 / P-384)` (8) | 2191.0 days |
| **International Gov & Research** | 12 | 43 | 7 | `ecc | 256 bits (curve: secp256r1 / P-256)` (9), `rsa | 2048 bits` (7), `rsa | 3072 bits` (7) | 1096.49 days |

## Breakdown by Vendor / Agency

| Vendor / Agency | Endpoints | Keys & Certs | Certs | Key Types & Sizes | Median Cert Validity |
| :--- | ---: | ---: | ---: | :--- | ---: |
| **Adobe** | 1 | 11 | 0 | `rsa | 2048 bits` | — |
| **Amazon** | 2 | 86 | 0 | `rsa | 2048 bits` | — |
| **Anthropic** | 1 | 2 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **Apple** | 1 | 3 | 0 | `rsa | 2048 bits` | — |
| **Asana** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **Atlassian** | 1 | 7 | 7 | `rsa | 2048 bits` | 730.0d |
| **Auth0** | 1 | 2 | 2 | `rsa | 2048 bits` | 5000.0d |
| **Brazilian Government (GOV.BR)** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Buildkite** | 1 | 1 | 1 | `rsa | 2048 bits` | 730.0d |
| **CERN** | 1 | 1 | 1 | `rsa | 2048 bits` | 3653.0d |
| **Chainguard** | 1 | 2 | 0 | `rsa | 4096 bits` | — |
| **CircleCI** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Cisco** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **Cloudflare** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **Coinbase** | 1 | 5 | 0 | `rsa | 4096 bits` | — |
| **Danish Government (MitID)** | 1 | 3 | 3 | `rsa | 2048 bits`, `rsa | 3072 bits` | 7305.0d |
| **Databricks** | 1 | 3 | 0 | `rsa | 2048 bits` | — |
| **Discord** | 1 | 1 | 0 | `rsa | 4096 bits` | — |
| **Docker** | 1 | 2 | 2 | `rsa | 2048 bits` | 5000.0d |
| **DocuSign** | 1 | 5 | 0 | `rsa | 2048 bits` | — |
| **Dropbox** | 1 | 5 | 0 | `rsa | 2048 bits` | — |
| **Epic Games** | 1 | 3 | 0 | `rsa | 2048 bits`, `rsa | 4096 bits` | — |
| **Estonian Government (RIA)** | 1 | 2 | 0 | `rsa | 4096 bits` | — |
| **European Commission** | 1 | 24 | 0 | `rsa | 3072 bits`, `ecc | 521 bits (curve: secp521r1 / P-521)`, `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **French Government (FranceConnect)** | 1 | 2 | 0 | `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **French Government (ProConnect)** | 1 | 2 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)`, `rsa | 4096 bits` | — |
| **GitHub** | 4 | 9 | 4 | `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | 2190.0d |
| **GitLab** | 1 | 3 | 0 | `rsa | 2048 bits`, `rsa | 4096 bits` | — |
| **Globus (DOE / NSF)** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Google** | 7 | 38 | 28 | `rsa | 2048 bits`, `ecc | 384 bits (curve: secp384r1 / P-384)`, `rsa | 4096 bits` | 8032.5d |
| **HashiCorp** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Hugging Face** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **IBM Cloud** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **ID.me** | 1 | 3 | 3 | `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | 199.0d |
| **Intuit** | 1 | 2 | 0 | `rsa | 2048 bits`, `rsa | 1024 bits` | — |
| **Kakao** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **LINE** | 1 | 20 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **LinkedIn** | 1 | 1 | 0 | `rsa | 4096 bits` | — |
| **Meta** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **Microsoft** | 1 | 8 | 8 | `rsa | 2048 bits` | 1826.0d |
| **Mistral AI** | 1 | 2 | 0 | `rsa | 4096 bits` | — |
| **Mozilla** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **NVIDIA** | 1 | 2 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)`, `rsa | 2048 bits` | — |
| **New Zealand Government (RealMe)** | 1 | 1 | 1 | `rsa | 2048 bits` | 397.0d |
| **Norwegian Government (Digdir)** | 2 | 3 | 2 | `rsa | 3072 bits`, `rsa | 2048 bits` | 1096.45d |
| **ORCID** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Okta** | 3 | 5 | 2 | `rsa | 2048 bits` | 5000.0d |
| **OneLogin** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **OpenAI** | 2 | 7 | 1 | `eddsa (Ed25519) | 256 bits`, `rsa | 2048 bits` | 3650.0d |
| **Oracle** | 1 | 1 | 1 | `rsa | 2048 bits` | 3652.0d |
| **PayPal** | 1 | 27 | 2 | `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)`, `xdh (X25519) | 256 bits` | 547.5d |
| **Red Hat** | 1 | 6 | 6 | `rsa | 2048 bits`, `rsa | 4096 bits` | 3652.0d |
| **Roblox** | 1 | 1 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **SAP** | 1 | 1 | 1 | `rsa | 2048 bits` | 3653.0d |
| **Salesforce** | 1 | 3 | 0 | `rsa | 4096 bits` | — |
| **Shopify** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **Sigstore** | 3 | 5 | 2 | `ecc | 384 bits (curve: secp384r1 / P-384)`, `rsa | 2048 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | 3555.87d |
| **Singapore Government (Singpass)** | 1 | 1 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **Slack** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **SpaceX** | 1 | 2 | 0 | `ecc | 384 bits (curve: secp384r1 / P-384)`, `rsa | 2048 bits` | — |
| **Spotify** | 1 | 3 | 0 | `rsa | 2048 bits` | — |
| **Tailscale** | 1 | 1 | 0 | `rsa | 4096 bits` | — |
| **Telegram** | 1 | 4 | 0 | `rsa | 2048 bits`, `eddsa (Ed25519) | 256 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)` | — |
| **UK Government (GOV.UK)** | 1 | 3 | 0 | `ecc | 256 bits (curve: secp256r1 / P-256)`, `rsa | 4096 bits` | — |
| **US CMS (Medicare / HealthCare.gov)** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **US Dept. of Defense (DISA)** | 3 | 72 | 72 | `rsa | 2048 bits`, `rsa | 4096 bits`, `ecc | 384 bits (curve: secp384r1 / P-384)` | 2191.0d |
| **US Dept. of Veterans Affairs** | 2 | 3 | 0 | `rsa | 2048 bits` | — |
| **US Federal PKI (FPKI)** | 3 | 18 | 18 | `rsa | 4096 bits`, `rsa | 2048 bits`, `rsa | 3072 bits` | 3532.04d |
| **US GSA (Cloud.gov)** | 1 | 2 | 1 | `rsa | 2048 bits` | 365.0d |
| **US GSA (Login.gov)** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
| **US NIH** | 1 | 1 | 1 | `rsa | 2048 bits` | 1825.0d |
| **Vercel** | 1 | 2 | 0 | `rsa | 2048 bits` | — |
| **Xero** | 1 | 1 | 1 | `rsa | 2048 bits` | 852.02d |
| **Yahoo** | 1 | 7 | 0 | `rsa | 1024 bits`, `ecc | 256 bits (curve: secp256r1 / P-256)`, `rsa | 2048 bits` | — |
| **Zoom** | 1 | 1 | 0 | `rsa | 2048 bits` | — |
