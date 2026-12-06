# key-watcher

Periodically downloads, parses, and archives public signing keys, JSON Web Key Sets (JWKS), and X.509 certificates from major identity, cloud, and AI providers into Git so commit history forms an auditable timeline of key rotations and certificate changes.

## How It Works

1. **Hourly GitHub Action** (`.github/workflows/watch-keys.yml`, scheduled at `:39` each hour plus on-demand `workflow_dispatch`) runs `scripts/fetch_keys.py` concurrently across 16 pooled HTTPS worker threads (with 5 jittered exponential-backoff retries per URL) against all endpoints configured in [`endpoints.toml`](./endpoints.toml).
2. **Vendor + Per-URL Hierarchy & One File Per Key/Certificate**:
   - Each watched URL maps deterministically to `keys/<vendor>/<filesystem-safe-url>/` (for example, `keys/google/www.googleapis.com_oauth2_v3_certs/`).
   - Upstream payloads (JWKS, `x5c`-backed JWKS, Google-style `{kid: PEM}` maps, GitHub `public_keys` JSON, Sigstore trust bundles, RFC 9421 `http-message-signatures-directory`, and raw PEM bundles) are split into individual files:
     - `*.crt.pem` — X.509 certificates (including certificates extracted from JWK `x5c` chains)
     - `*.pub.pem` — PEM SubjectPublicKeyInfo public keys
     - `*.jwk.json` — Pure JSON Web Keys (canonicalized with sorted keys)
3. **Parsed Certificate, Public Key & JWK Metadata**:
   - Every `.crt.pem` file includes human-readable `#` metadata comments above `-----BEGIN CERTIFICATE-----` (parsed in-process via OpenSSL's C `libcrypto` in [`scripts/openssl_lib.py`](./scripts/openssl_lib.py) — zero shell-outs and no strict `cryptography` ASN.1 rejections on legacy government/DoD PKI certificates) so `git diff` immediately shows what changed:
     - `First Seen` (preserved across hourly runs) and `Last Updated` (recorded when an existing key/cert changes in place)
     - `Common Name (CN)`, `Subject`, and `Issuer`
     - `Serial Number` (hex + decimal)
     - `Not Before`, `Not After` (ISO-8601 UTC), and computed `Validity Window` (days & hours)
     - `Key Type` (`rsa`, `ecc`, `eddsa`, `xdh`, `pqm` such as `ML-DSA-44`/`65`/`87`, `SLH-DSA`, `ML-KEM`, etc.) and `Key Size` / curve / NIST security level
     - `Signature Algorithm`, `Is CA`, `Self-Signed`, `Key Usage`, and `Subject Alternative Names`
     - `Certificate SHA-256` and `SPKI SHA-256` fingerprints (plus JWK attributes when extracted from `x5c`)
   - Bare `.pub.pem` files carry `# First Seen`, `# Key Type`, `# Key Size`, and `# SPKI SHA-256` comments; `.jwk.json` files include a top-level `"_key_watcher"` block with `first_seen`, `key_type`, `key_size`, and `spki_sha256`.
4. **Compiled & Longitudinal Ecosystem Statistics ([`stats/SUMMARY.md`](./stats/SUMMARY.md))**:
   - [`scripts/generate_stats.py`](./scripts/generate_stats.py) compiles distributions across key families (`rsa`, `ecc`, `eddsa`, `xdh`, `pqm`), bit sizes & curves, X.509 certificate validity windows (overall, leaf vs CA, and duration buckets), signature algorithms, and sector comparisons (Commercial/Cloud/AI vs US Gov `.gov` vs US Mil `.mil`).
   - Writes deterministic current stats to [`stats/current.json`](./stats/current.json) and appends timestamped snapshots to [`stats/history.jsonl`](./stats/history.jsonl) and [`stats/history.csv`](./stats/history.csv) whenever any key/certificate distribution changes, tracking shifts toward newer algorithms or shorter validity windows over time.
5. **Git-Native Rotation History**:
   - `HEAD` reflects the currently active keys and certificates at each URL: new keys are added, modified keys are updated in place, and retired keys are pruned only after multi-sample fresh-connection verification confirms they are no longer served across load-balanced replicas (while transient HTTP failures preserve existing files untouched), making `git log -p -- keys/ stats/` a clean historical ledger of every addition, update, and retirement.

## Watched Vendors & Endpoints

Configured in [`endpoints.toml`](./endpoints.toml):

| Vendor | Endpoint Purpose | URL |
| :--- | :--- | :--- |
| **Google** | OAuth2 / Sign-In X.509 Certificates | `https://www.googleapis.com/oauth2/v1/certs` |
| **Google** | Firebase Auth ID Token X.509 Certificates | `https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com` |
| **Google** | Firebase Auth Session Cookie JWKS | `https://identitytoolkit.googleapis.com/v1/sessionCookiePublicKeys` |
| **Google** | Cloud Identity-Aware Proxy (IAP) JWKS | `https://www.gstatic.com/iap/verify/public_key-jwk` |
| **Google** | Workspace Chat App X.509 Certificates | `https://www.googleapis.com/service_accounts/v1/metadata/x509/chat@system.gserviceaccount.com` |
| **Google** | Confidential Space Attestation X.509 Certs | `https://www.googleapis.com/service_accounts/v1/metadata/x509/signer@confidentialspace-sign.iam.gserviceaccount.com` |
| **Google** | Google Trust Services Root CA Bundle | `https://pki.goog/roots.pem` |
| **GitHub** | GitHub Actions OIDC JWKS & Certificates | `https://token.actions.githubusercontent.com/.well-known/jwks` |
| **GitHub** | GitHub OAuth / Apps OIDC JWKS & Certs | `https://github.com/login/oauth/.well-known/jwks` |
| **GitHub** | Secret Scanning Webhook Public Keys | `https://api.github.com/meta/public_keys/secret_scanning` |
| **GitHub** | GitHub Copilot API Public Keys | `https://api.github.com/meta/public_keys/copilot_api` |
| **Microsoft** | Entra ID & Consumer Accounts Common v2.0 JWKS & Certs | `https://login.microsoftonline.com/common/discovery/v2.0/keys` |
| **Apple** | Sign in with Apple OIDC JWKS | `https://appleid.apple.com/auth/keys` |
| **Meta** | Facebook Login & Limited Login OIDC JWKS | `https://www.facebook.com/.well-known/oauth/openid/jwks/` |
| **OpenAI** | OpenAI Auth / Sign in with ChatGPT JWKS | `https://auth.openai.com/.well-known/jwks.json` |
| **OpenAI** | ChatGPT Agent HTTP Message Signatures Keys | `https://chatgpt.com/.well-known/http-message-signatures-directory` |
| **Anthropic** | Claude Code Session Identity JWKS | `https://api.anthropic.com/v1/code/.well-known/jwks.json` |
| **Amazon** | AWS Cognito Identity Global OIDC JWKS | `https://cognito-identity.amazonaws.com/.well-known/jwks_uri` |
| **Amazon** | Twitch OIDC JWKS | `https://id.twitch.tv/oauth2/keys` |
| **Salesforce** | Salesforce Identity OIDC JWKS | `https://login.salesforce.com/id/keys` |
| **LinkedIn** | Sign in with LinkedIn OIDC JWKS | `https://www.linkedin.com/oauth/openid/jwks` |
| **Slack** | Sign in with Slack OIDC JWKS | `https://slack.com/openid/connect/keys` |
| **Discord** | Discord OIDC & Social SDK JWKS | `https://discord.com/api/oauth2/keys` |
| **PayPal** | PayPal OIDC JWKS & Certificates | `https://api-m.paypal.com/v1/oauth2/certs` |
| **Yahoo** | Yahoo Sign-In OIDC JWKS | `https://api.login.yahoo.com/openid/v1/certs` |
| **Atlassian** | Atlassian Identity JWKS & Certificates | `https://auth.atlassian.com/.well-known/jwks.json` |
| **GitLab** | GitLab OIDC & CI/CD Workload Identity JWKS | `https://gitlab.com/oauth/discovery/keys` |
| **Vercel** | Vercel OIDC Workload Federation JWKS | `https://oidc.vercel.com/.well-known/jwks` |
| **Hugging Face** | Sign in with Hugging Face OIDC JWKS | `https://huggingface.co/oauth/jwks` |
| **Shopify** | Shopify / Shop Identity OIDC JWKS | `https://accounts.shopify.com/oauth/discovery/keys` |
| **Adobe** | Adobe Identity Management System (IMS) JWKS | `https://ims-na1.adobelogin.com/ims/keys` |
| **Intuit** | Intuit (QuickBooks / TurboTax) OIDC JWKS | `https://oauth.platform.intuit.com/op/v1/jwks` |
| **Cisco** | Cisco Identity OIDC JWKS | `https://id.cisco.com/oauth2/v1/keys` |
| **Xero** | Xero Identity OIDC JWKS & Certificates | `https://identity.xero.com/.well-known/openid-configuration/jwks` |
| **Zoom** | Zoom OIDC JWKS | `https://zoom.us/oauth2/oidc/jwks` |
| **Spotify** | Spotify OIDC JWKS | `https://accounts.spotify.com/oidc/certs/v1` |
| **LINE** | LINE Login OIDC JWKS | `https://api.line.me/oauth2/v2.1/certs` |
| **Kakao** | Kakao Login OIDC JWKS | `https://kauth.kakao.com/.well-known/jwks.json` |
| **Telegram** | Telegram Login OIDC JWKS | `https://oauth.telegram.org/.well-known/jwks.json` |
| **Roblox** | Roblox OIDC JWKS | `https://apis.roblox.com/oauth/v1/certs` |
| **Epic Games** | Epic Games Account Services OIDC JWKS | `https://api.epicgames.dev/epic/oauth/v2/.well-known/jwks.json` |
| **HashiCorp** | Terraform Cloud Workload Identity JWKS | `https://app.terraform.io/.well-known/jwks` |
| **Buildkite** | Buildkite Agent OIDC JWKS & Certificates | `https://agent.buildkite.com/.well-known/jwks` |
| **Sigstore** | Fulcio Code-Signing CA Trust Bundle | `https://fulcio.sigstore.dev/api/v2/trustBundle` |
| **Sigstore** | Sigstore Dex OIDC JWKS | `https://oauth2.sigstore.dev/auth/keys` |
| **Sigstore** | Rekor Transparency Log Public Key | `https://rekor.sigstore.dev/api/v1/log/publicKey` |
| **Okta** | Okta Corporate Org OIDC JWKS | `https://okta.okta.com/oauth2/v1/keys` |
| **Okta** | Okta Global Login OIDC JWKS | `https://login.okta.com/oauth2/v1/keys` |
| **Okta** | Okta Customer & Developer Identity JWKS & Certs | `https://id.okta.com/.well-known/jwks.json` |
| **Auth0** | Auth0 Platform OIDC JWKS & Certificates | `https://auth0.auth0.com/.well-known/jwks.json` |
| **OneLogin** | OneLogin Global OIDC JWKS | `https://openid-connect.onelogin.com/oidc/2/certs` |
| **Oracle** | Oracle Cloud / Identity Global Signing Certs & JWKS | `https://login-ext.identity.oraclecloud.com/admin/v1/SigningCert/jwk` |
| **SpaceX** | SpaceX Starlink Public API OIDC JWKS | `https://starlink.com/api/auth/.well-known/openid-configuration/jwks` |
| **Cloudflare** | Cloudflare Corporate Zero Trust Access JWKS | `https://cloudflare.cloudflareaccess.com/cdn-cgi/access/certs` |
| **IBM Cloud** | IBM Cloud IAM Global OIDC JWKS | `https://iam.cloud.ibm.com/identity/keys` |
| **Red Hat** | Red Hat SSO OIDC JWKS & Certificates | `https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/certs` |
| **SAP** | SAP Cloud Identity Services OIDC JWKS & Certs | `https://accounts.sap.com/oauth2/certs` |
| **NVIDIA** | NVIDIA Account & NGC OIDC JWKS | `https://login.nvidia.com/.well-known/jwks.json` |
| **Databricks** | Databricks Unified Account OIDC JWKS | `https://accounts.cloud.databricks.com/oidc/jwks.json` |
| **Mistral AI** | Mistral AI Platform & Le Chat OIDC JWKS | `https://auth.mistral.ai/.well-known/jwks.json` |
| **Tailscale** | Tailscale OIDC Workload Identity JWKS | `https://login.tailscale.com/.well-known/jwks.json` |
| **Chainguard** | Chainguard Enforce Workload Identity JWKS | `https://issuer.enforce.dev/keys` |
| **Docker** | Docker ID & Docker Hub OIDC JWKS & Certificates | `https://login.docker.com/.well-known/jwks.json` |
| **CircleCI** | CircleCI Global OIDC Public JWKS | `https://oidc.circleci.com/.well-known/jwks-pub.json` |
| **Mozilla** | Mozilla / Firefox Accounts OIDC JWKS | `https://oauth.accounts.firefox.com/v1/jwks` |
| **DocuSign** | DocuSign Identity OIDC JWKS | `https://account.docusign.com/openid-configuration/jwks` |
| **Dropbox** | Dropbox OIDC JWKS | `https://www.dropbox.com/.well-known/jwks` |
| **Asana** | Asana OIDC JWKS | `https://app.asana.com/api/1.0/openid_connect/jwks` |
| **Coinbase** | Coinbase OAuth / OIDC JWKS | `https://login.coinbase.com/.well-known/jwks.json` |
| **ORCID** | ORCID Global Researcher Identity OIDC JWKS | `https://orcid.org/oauth/jwks` |
| **US GSA (Login.gov)** | Login.gov Citizen & Agency OIDC JWKS | `https://secure.login.gov/api/openid_connect/certs` |
| **US GSA (Cloud.gov)** | Cloud.gov FedRAMP Platform UAA OIDC JWKS | `https://login.fr.cloud.gov/token_keys` |
| **US Dept. of Veterans Affairs** | VA.gov Veteran Verification OIDC JWKS | `https://api.va.gov/oauth2/veteran-verification/v1/keys` |
| **US Dept. of Veterans Affairs** | VA.gov Veteran Health / FHIR API OIDC JWKS | `https://api.va.gov/oauth2/health/v1/keys` |
| **US CMS** | Medicare / HealthCare.gov IDM OIDC JWKS | `https://idm.cms.gov/oauth2/v1/keys` |
| **US NIH** | National Institutes of Health STS OIDC JWKS | `https://stsstg.nih.gov/openid/connect/jwks.json` |
| **ID.me** | Federal Credential Service Provider JWKS & Certs | `https://api.id.me/oidc/.well-known/jwks` |
| **Globus (DOE / NSF)** | Research & National Labs Federation OIDC JWKS | `https://auth.globus.org/jwk.json` |
| **US Federal PKI (FPKI)** | Federal Common Policy CA G2 Root Certificate | `https://repo.fpki.gov/fcpca/fcpcag2.crt` |
| **US Federal PKI (FPKI)** | Agency & Bridge CAs Issued by FCPCA G2 | `https://repo.fpki.gov/fcpca/caCertsIssuedByfcpcag2.p7c` |
| **US Federal PKI (FPKI)** | Cross-Certificates Issued to FCPCA G2 | `https://repo.fpki.gov/fcpca/caCertsIssuedTofcpcag2.p7c` |
| **US Dept. of Defense (DISA)** | DoD Unclassified PKI Root & Intermediate CAs | `https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_DoD.zip` |
| **US Dept. of Defense (DISA)** | DoD External Certification Authority (ECA) Bundle | `https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_ECA.zip` |
| **US Dept. of Defense (DISA)** | DoD Interoperability / Bridge (WCF) PKI Bundle | `https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_WCF.zip` |
| **UK Government (GOV.UK)** | GOV.UK One Login Citizen OIDC JWKS | `https://oidc.account.gov.uk/.well-known/jwks.json` |
| **European Commission** | EU Login Institutional OIDC JWKS | `https://ecas.ec.europa.eu/cas/oauth2/keys` |
| **French Government** | FranceConnect National Citizen OIDC JWKS | `https://oidc.franceconnect.gouv.fr/api/v2/jwks` |
| **French Government** | ProConnect / AgentConnect Public Sector JWKS | `https://auth.agentconnect.gouv.fr/api/v2/jwks` |
| **Brazilian Government** | GOV.BR National Digital Identity OIDC JWKS | `https://sso.acesso.gov.br/jwk` |
| **Singapore Government** | Singpass National Digital Identity OIDC JWKS | `https://id.singpass.gov.sg/.well-known/keys` |
| **Norwegian Government** | Norway ID-porten National Citizen OIDC JWKS | `https://idporten.no/jwks.json` |
| **Norwegian Government** | Norway Maskinporten OIDC JWKS & Certificate | `https://maskinporten.no/jwk` |
| **Danish Government** | Denmark MitID / NemLog-in Broker OIDC JWKS | `https://pp.netseidbroker.dk/op/.well-known/openid-configuration/jwks` |
| **Estonian Government** | Estonia TARA National e-ID OIDC JWKS | `https://tara.ria.ee/oidc/jwks` |
| **New Zealand Government** | New Zealand RealMe National Identity OIDC JWKS | `https://api.realme.govt.nz/.well-known/keys` |
| **CERN** | CERN SSO OIDC JWKS & Certificate | `https://auth.cern.ch/auth/realms/cern/protocol/openid-connect/certs` |

## Running Locally

```bash
pip install -r requirements.txt
python3 scripts/fetch_keys.py
```

Run the test suite:

```bash
python3 -m unittest discover -s tests -v
```
