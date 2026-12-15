# Architectural Proposal: Native Strict Certificate Profile via NetworkSecurityConfig (`android-strict-cert`)

> **Updated 2026-12-15 (Minimal Conscrypt-only CT-Pattern Architecture):**
> This proposal has been refined from the earlier monolithic POC (`feature/crl-oob-fetching`) into a minimal, aconfig-gated, Conscrypt-only design following Android's Certificate Transparency (CT) plumbing pattern. EST client certificate enrollment has been split into a separate track (`feature/est-enrollment`).

---

## 1. Goal & Scope

Allow enterprise applications to opt into strict X.509 certificate chain and revocation validation by declaring `<security-profile name="android-strict-cert"/>` and `<crl-domains>` in their standard `network_security_config.xml`, with **zero application code changes** and **zero changes to apps that do not declare the profile**.

- **Target audience:** Enterprise apps connecting to a known set of servers and PKIs. General-purpose web browsing is explicitly out of scope (so comprehensive public-web revocation datasets such as CRLite are not required).
- **Per-app / per-domain scoping:** Declared in `<base-config>` or `<domain-config>`. Disabled by default; never enforced globally.
- **Out of scope for v1:** Negotiated TLS cipher-suite restrictions, `<niap-*>` per-knob overrides, dynamic preset loading from a priv-app (`createPackageContext`), and EST client certificate enrollment (tracked separately in `feature/est-enrollment`).

```xml
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">corp.example.com</domain>
        <security-profile name="android-strict-cert" />
        <crl-domains>
            <domain includeSubdomains="false">crl.corp.example.com</domain>
        </crl-domains>
        <trust-anchors>
            <certificates src="@raw/corp_ca" />
            <certificates src="system" />
        </trust-anchors>
    </domain-config>
</network-security-config>
```

---

## 2. Conscrypt-Only CT-Pattern Design

On Android 26Q2 (`stallion-trunk_staging-userdebug`), `RELEASE_CONSCRYPT_NSC=true`, so `external/conscrypt/nsc` (`framework-conscrypt-nsc`) is active and `frameworks/base/packages/NetworkSecurityConfig` is disabled. All changes live inside `external/conscrypt` (plus a 1-file aconfig enablement in `build/release` for `trunk_staging`), with **zero modifications to `frameworks/base` or `libcore`**.

Rather than duplicating validation logic in `NetworkSecurityTrustManager`, the implementation reuses `TrustManagerImpl.verifyChain()` along the exact same policy path used by Certificate Transparency:

1. **CL 1 — XML parsing & policy plumbing (`strict_cert_profile` aconfig flag):**
   - `XmlConfigSource` parses `<security-profile name="android-strict-cert"/>` and `<crl-domains>` (`<domain includeSubdomains="...">host</domain>`).
   - `NetworkSecurityConfig` stores the strict-profile flag and CRL domains, and filters out `UserCertificateSource` (while preserving `SystemCertificateSource` and developer-embedded `@raw/...` anchors).
   - `NetworkSecurityTrustManager` attaches a `ConscryptNetworkSecurityPolicy` carrying the strict flag and CRL domain allowlist to its `TrustManagerImpl` delegate.
   - `TrustManagerImpl.verifyChain()` queries `policy.isStrictCertVerificationRequired(host)` (mirroring `policy.isCertificateTransparencyVerificationRequired(host)`).
2. **CL 2 — Strict chain strength (`ChainStrengthAnalyzer.checkStrict`):**
   - Enforces RSA >= 3072 bits, EC P-384 or P-521 only, and SHA-384/SHA-512 signatures across the entire untrusted chain (leaf + all intermediates).
3. **CL 3 — Profile rules (`StrictCertProfilePKIXCertPathChecker`):**
   - Small `PKIXCertPathChecker` added to `PKIXParameters` alongside `ExtendedKeyUsagePKIXCertPathChecker`: rejects end-entity certs with `CA:TRUE`, requires AKID (`2.5.29.35`), SKID (`2.5.29.14`), KeyUsage (`2.5.29.15`), and `serverAuth` EKU (`1.3.6.1.5.5.7.3.1`), and rejects prohibited TLD wildcards (`*.com`, `*.net`, `*.org`, `*.gov`, `*.edu`).
4. **CL 4 — Hard-fail revocation (`StrictCertRevocationChecker` + `ICrlFetcher.aidl`):**
   - Reuses Conscrypt's existing stapled OCSP check (`setOcspResponses`) for the end-entity when a staple is present.
   - For intermediate CAs (and the end-entity when no OCSP staple is present), extracts HTTP/HTTPS CDP URLs, checks the host against declared `<crl-domains>`, fetches the CRL out-of-band via a dedicated minimal AIDL interface (`android.security.net.config.crl.ICrlFetcher`, completely decoupled from EST), validates the CRL (SHA-384/512 signature, issuer DN match, issuer `KeyUsage.cRLSign`, cryptographic signature verification, `thisUpdate`/`nextUpdate` validity window, unsupported critical extension rejection), attaches validated CRLs to a `CertStore`, and fails closed if revocation status cannot be determined or the cert is revoked.

### Per-CL Size Breakdown (`external/conscrypt`)

| CL | Description | Production LOC (excl. `repackaged/` & tests) | Total Diff (incl. `repackaged/` & tests) |
|---|---|---|---|
| CL 1 | NSC parse + CT-pattern policy plumbing + aconfig flag | +207 / -2 | +297 / -4 |
| CL 2 | `ChainStrengthAnalyzer.checkStrict()` | +59 / -1 | +174 / -2 |
| CL 3 | `StrictCertProfilePKIXCertPathChecker` | +120 / -0 | +472 / -0 |
| CL 4 | `StrictCertRevocationChecker` + `CrlFetcherClient` + `ICrlFetcher.aidl` | +401 / -0 | +1,098 / -0 |
| **Total** | **All 4 CLs** | **+787 / -3** | **+2,041 / -6** |

*(Down from +1,704 / -8 in `external/conscrypt` plus +470 / -2 in `frameworks/base` in the monolithic POC, while adding unit tests for all 4 CLs and decoupling EST completely.)*

---

## 3. Out-of-Band CRL Fetcher Packaging & Threat Model

- In the POC, `cert-manager-system` exports `CrlFetcherService` (`android.security.net.config.crl.FETCH_CRL`) as a separate service from EST. `external/conscrypt/Android.bp` no longer imports `CertManagerGoogle.apk`.
- For a production platform integration, the CRL fetcher should be hosted in a dedicated system service (e.g., `frameworks/base` or `NetworkStack` / `Connectivity`) with:
  - Caller `INTERNET` permission enforcement and CDP URL allowlist checks (preventing confused-deputy exfiltration).
  - Size limits (e.g., 5 MiB), connect/read timeouts, per-user/profile cache isolation, and monotonic CRL freshness checks.
  - All cryptographic CRL signature verification performed in the verifying process (Conscrypt), never trusting the HTTP transport.
