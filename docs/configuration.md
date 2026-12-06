# Configuration

Conrad reads an optional YAML file (`-config file` or `CONRAD_CONFIG`) and then `CONRAD_*` environment variables. Environment variables win.

| Environment | YAML | Default | Description |
| --- | --- | --- | --- |
| `CONRAD_DATA_DIR` | `data_dir` | `./data` (`/data` in Docker) | database and key storage |
| `CONRAD_HOSTNAMES` | `hostnames` | — | names on Conrad's own TLS certificate, comma separated; the first is used in URLs |
| `CONRAD_EXTERNAL_URL` | `external_url` | `https://<first hostname>` | base URL used in ACME directories, CRL and AIA links; set it when behind a proxy or on a non-standard port |
| `CONRAD_HTTPS_ADDR` | `https_addr` | `:443` | main listener (UI, API, ACME) |
| `CONRAD_HTTP_ADDR` | `http_addr` | `:80` | plain HTTP: `/roots`, CRLs, `/healthz` and a redirect to HTTPS; `none` disables it |
| `CONRAD_TLS_MODE` | `tls_mode` | `self` | `self`: HTTPS with a certificate from the default issuer, renewed automatically. `off`: plain HTTP on `https_addr`, for use behind a TLS-terminating proxy |
| `CONRAD_TLS_KEY_EXCHANGE` | `tls_key_exchange` | all groups below | key exchange groups allowed on Conrad's own TLS listener, comma separated: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `secp256r1` (`P-256`), `secp384r1` (`P-384`), `secp521r1` (`P-521`). See [Post-quantum status](#post-quantum-status) |
| `CONRAD_DNS_RESOLVERS` | `dns_resolvers` | system | resolvers for challenge validation, e.g. `192.168.1.1:53` |
| `CONRAD_CA_PASSPHRASE` | — | — | unlock the CA at start (prefer the `_FILE` form) |
| `CONRAD_CA_PASSPHRASE_FILE` | `ca_passphrase_file` | — | file holding the passphrase |
| `CONRAD_LOG_LEVEL` | `log.level` | `info` | `debug`, `info`, `warn`, `error` |
| `CONRAD_LOG_FORMAT` | `log.format` | `text` | `text` or `json` |
| `CONRAD_PKCS11_MODULE` | `pkcs11.module` | — | path of the PKCS#11 library; enables the HSM key provider |
| `CONRAD_PKCS11_TOKEN_LABEL` | `pkcs11.token_label` | — | token to use |
| `CONRAD_PKCS11_PIN` / `_FILE` | `pkcs11.pin_file` | — | user PIN, used to unlock the CA at start |

Only for `conrad init` and `conrad reset-admin`: `CONRAD_ADMIN_PASSWORD`.

Everything else (issuers, policies, notifications, OIDC, password login) is configured from the web UI and stored in the database.

## Post-quantum status

**Key exchange (supported).** When Conrad terminates TLS itself (`tls_mode: self`), TLS 1.3 connections use hybrid post-quantum key exchange whenever the client supports it: `X25519MLKEM768`, `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` (ML-KEM combined with classical ECDH, so an attacker has to break both). Clients without hybrid support fall back to X25519 or P-256/P-384/P-521, and TLS 1.2 clients still connect with classical ECDHE. This protects session keys against "harvest now, decrypt later" attacks.

Outbound connections (SMTP notifications, ACME `http-01` and `tls-alpn-01` validation) use Go's defaults, which offer the same hybrid groups; whether they are used depends on the remote server.

**Changing the algorithms.** `tls_key_exchange` restricts the allowed groups, so changing the algorithm takes a config change and a restart, with no code change. The order of the list does not matter: a hybrid group is always chosen when the client supports one.

```yaml
# Pick one.

# Highest security level only (ML-KEM-1024 + P-384). Clients that support
# only X25519MLKEM768, such as current browsers, need an extra round trip
# (HelloRetryRequest); clients without it cannot connect.
tls_key_exchange: [SecP384r1MLKEM1024]

# Hybrid only: refuse clients without post-quantum key exchange.
# Without a classical group Conrad also refuses TLS 1.2.
# tls_key_exchange: [X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024]

# Prefer the strongest hybrid but keep a classical fallback.
# tls_key_exchange: [SecP384r1MLKEM1024, X25519MLKEM768, secp384r1]
```

**Checking what is in effect.** At startup Conrad runs one in-memory handshake per configured group and logs the groups it can actually negotiate (`tls key exchange groups=[...] post_quantum=true`). It logs a warning when a configured group is unavailable or no hybrid group is left. Groups can disappear for these reasons:

- `GODEBUG=tlsmlkem=0` disables all hybrid groups, and `GODEBUG=tlssecpmlkem=0` disables the two NIST-curve hybrids. Don't set them unless a broken middlebox requires it.
- In FIPS 140-3 mode (`GODEBUG=fips140=on`) X25519 is unavailable; the hybrids and the NIST curves remain.

With `tls_mode: off` behind a reverse proxy, Conrad's TLS settings do not apply: configure and verify hybrid key exchange on the proxy.

**Crypto inventory.** `GET /api/v1/system/crypto` (signed-in admins) reports where cryptography lives and what is in use, so it can be tracked automatically:

- `tls`: mode, configured and effective key exchange groups, whether post-quantum key exchange is active, and handshakes since start by negotiated group (the share of post-quantum connections);
- `fips140` and `keyProvider` (`software` or `pkcs11`);
- `authorities`: for each root and issuer, its key algorithm, the algorithm it signs with, and the algorithm its own certificate is signed with;
- `certificates.activeByKeyAlgorithm`: valid certificates by subject key algorithm;
- `postQuantumSignatures`: always `supported: false` today, with the reason.

**Certificates (not supported).** Certificates, CRLs and OCSP responses issued by Conrad, and Conrad's own TLS certificate, are signed with classical algorithms (RSA or ECDSA, or Ed25519 for an imported CA key). There are no ML-DSA (or SLH-DSA) certificates: Go's `crypto/x509` cannot parse or create them, Go has no public ML-DSA API, the PKCS#11 provider has no ML-DSA mechanism, and mainstream TLS clients and ACME clients do not accept them yet. Hybrid key exchange does not make certificate authentication quantum-resistant.

Until post-quantum signatures are usable, prefer the strongest classical option for new CAs (`ecdsa-p384`) and keep leaf lifetimes short, so that replacing algorithms later means waiting for certificates to rotate rather than for them to expire years from now.

## Example

```yaml
data_dir: /var/lib/conrad
hostnames: [ca.home.lab, conrad.home.lab]
dns_resolvers: [192.168.1.1:53]
ca_passphrase_file: /etc/conrad/passphrase
log:
  format: json
```

## Behind a reverse proxy

Either let the proxy pass TLS through to Conrad (recommended: Conrad renews its own certificate), or terminate TLS at the proxy:

```sh
CONRAD_TLS_MODE=off CONRAD_HTTPS_ADDR=127.0.0.1:8080 CONRAD_HTTP_ADDR=none \
CONRAD_EXTERNAL_URL=https://ca.home.lab conrad serve
```

ACME clients reach Conrad through the proxy. Conrad's validators connect directly to the hosts being validated on port 80 (http-01) or 443 (tls-alpn-01), as RFC 8555 requires.
