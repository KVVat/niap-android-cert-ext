# Design: Out-of-band CRL Fetching & Cleartext Whitelist Bypass

This document details the architectural design for executing out-of-band Certificate Revocation List (CRL) fetching over HTTP while maintaining application-level cleartext blocking (`cleartextTrafficPermitted="false"`).

---

## 1. Background & Problem Statement

Under the strict NIAP validation profile, online revocation verification (OCSP or CRL) is mandatory. However, CRL files are historically distributed over unencrypted HTTP (to avoid circular dependency loops during TLS establishment).

If an application enforces strict network security by setting `cleartextTrafficPermitted="false"`, the standard Android network stack blocks all plaintext HTTP traffic from the application process. This directly prevents standard CRL retrieval, causing valid connections to fail with revocation status unknown errors.

### 1.1 Why CRL Fails on Stock Android (Execution & Failure Point)

When an application attempts to connect to a secure TLS server, the verification flow enters the following path, which ultimately fails under stock Android:

1. **Verification Trigger**: During the TLS handshake, `Conscrypt` calls the platform's `NetworkSecurityTrustManager.checkServerTrusted()`.
2. **Revocation Check**: The trust manager delegates to the platform's `CertPathValidator` (PKIX validation engine). If a certificate in the chain does not support OCSP (lacks the AIA OCSP extension) or if OCSP fails, the validator falls back to checking the **CRL Distribution Points (CDP)** extension in the certificate.
3. **HTTP Fetch Attempt**: The internal Java/Android cert-path engine attempts to resolve the `http://...` URL found in the CDP by opening a plaintext HTTP connection via standard socket APIs.
4. **Cleartext Block (The Failure Point)**:
   * **Location**: **`libcore.io.BlockGuardOs`** (at the socket creation layer) and **`android.security.NetworkSecurityPolicy`**.
   * **Behavior**: Before the socket connection is established, the platform's `BlockGuard` checks if cleartext traffic is permitted. Since `cleartextTrafficPermitted="false"` is active for the app, `BlockGuard` intercepts the plaintext socket creation and immediately throws a **`java.io.IOException`** (with a message like `Cleartext HTTP traffic to crl.example.com not permitted`).
5. **TLS Abort**:
   * **Location**: **`com.android.org.conscrypt`** (JSSE Provider).
   * **Behavior**: Because the CRL download was blocked, `CertPathValidator` cannot determine the revocation status. Under the strict NIAP profile (where soft-failing is prohibited via `Option.NO_FALLBACK`), the validation fails, throwing a `CertPathValidatorException`. Conscrypt catches this, aborts the TLS handshake, and throws a **`javax.net.ssl.SSLHandshakeException`** to the calling application.

### 1.2 The Security Dilemma of `cleartextTrafficPermitted`

A naive solution to this problem would be to configure a domain-level exception in the app's `network-security-config.xml`:

```xml
<!-- DANGEROUS / NON-COMPLIANT BYPASS -->
<domain-config cleartextTrafficPermitted="true">
    <domain>crl.service.gov</domain>
</domain-config>
```

However, this approach is **highly insecure** and fails NIAP security guidelines for the following reasons:
* **Arbitrary Cleartext Risk**: Setting `cleartextTrafficPermitted="true"` for a domain permits **any** plaintext HTTP traffic to that domain originating from the application. If the application is compromised or contains a malicious dependency, it could use this exception as a **covert channel for data exfiltration**, sending sensitive user data via raw HTTP POST/GET requests to the whitelisted domain.
* **Lack of Traffic Scoping**: The platform's `NetworkSecurityConfig` only scopes cleartext permission by *hostname*, not by *protocol payload*. It cannot guarantee that the HTTP traffic is restricted *only* to downloading static DER-encoded CRL files.
* **Compliance Violation**: Allowing arbitrary cleartext connections to any domain violates the strict transport security requirements of the MDF PP.

### 1.3 The Solution: Protocol-Specific Out-of-Band Delegation

To resolve this dilemma, we need a mechanism that **allows only CRL-specific downloads** to pass through, without widening the application's cleartext attack surface.

Our design achieves this by **delegating the CRL retrieval to the privileged system service (`cert-manager-system`)**:
1. The application's process space remains **strictly sandboxed** with `cleartextTrafficPermitted="false"`, preventing all raw HTTP egress.
2. The TLS socket engine (`Conscrypt`) extracts the CDP URL and forwards it via secure Binder IPC to `cert-manager-system`.
3. The daemon (which runs under a system context and is exempt from app-level network security policies) downloads the CRL and streams the raw bytes back to Conscrypt via a `ParcelFileDescriptor`.
4. This ensures that **the only plaintext HTTP traffic allowed is the retrieval of static CRLs by a trusted system daemon**, and the application process itself remains completely blocked from initiating any plaintext communication.

---

## 2. Proposed Architecture

To bypass the application-level restriction safely without exposing the app to arbitrary cleartext risks, we delegate the CRL downloading to the **privileged daemon service (`cert-manager-system`)**, which is exempt from the app-level network security policy.

Furthermore, to prevent the daemon from being abused as a proxy for arbitrary cleartext exfiltration, a **declarative CRL Whitelist** is configured per-domain.

### Declarative XML Schema (`network-security-config.xml`)

We introduce two new elements inside `<domain-config>`, aligned at the same hierarchy level as `<est-server>`:

```xml
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">secure.service.gov</domain>
        <security-profile name="niap-strict" />
        
        <!-- Toggle CRL revocation checks -->
        <crl-checking-enabled>true</crl-checking-enabled>
        
        <!-- List of HTTP domains explicitly permitted for CRL downloads -->
        <crl-endpoint-whitelist>
            <domain includeSubdomains="true">crl.service.gov</domain>
            <domain includeSubdomains="false">crl-backup.internal.net</domain>
        </crl-endpoint-whitelist>
    </domain-config>
</network-security-config>
```

---

## 3. Execution & Data Flow

```
+---------------+              +------------------+             +-----------------------+
|  Application  |              |    Conscrypt     |             |  cert-manager-system  |
|  (TLS Socket) |              |  (TrustManager)  |             |   (Privileged App)    |
+-------+-------+              +--------+---------+             +-----------+-----------+
        |                               |                                   |
        |  1. Connect (TLS Handshake)   |                                   |
        +------------------------------>+                                   |
        |                               | 2. Parse Server Cert              |
        |                               |    Extract CDP HTTP URL           |
        |                               |                                   |
        |                               | 3. Match URL against              |
        |                               |    crl-endpoint-whitelist         |
        |                               |                                   |
        |                               | 4. Fetch Request (IPC)            |
        |                               +---------------------------------->+
        |                               |                                   | 5. Check cache validity
        |                               |                                   |    (nextUpdate timestamp)
        |                               |                                   |
        |                               |                                   | 6. HTTP GET (Out-of-band)
        |                               |                                   |    (Bypasses app network policy)
        |                               |                                   +-----+
        |                               |                                   |     |
        |                               |                                   |<----+
        |                               |                                   |
        |                               | 7. Return File Descriptor         |
        |                               |    (ParcelFileDescriptor)         |
        |                               +<----------------------------------+
        |                               |
        |                               | 8. Verify Chain with CRL
        |  9. Handshake Successful      |
        +<------------------------------+
```

### Performance & Memory Optimizations
* **Caching (daemon-side)**: The `cert-manager-system` stores downloaded CRL binaries in secure device storage (`/data/system/`). When a CRL fetch is requested, the daemon reads the `nextUpdate` field of the cached CRL. If the current time is before `nextUpdate`, the cached file is returned immediately without executing any HTTP request.
* **IPC Streaming**: To transfer potentially large CRL files (exceeding 1MB Binder transaction limits), the daemon returns a `ParcelFileDescriptor` pointing to the cached file. Conscrypt streams the data directly from the kernel space.

---

## 4. Expected POC Modifications

### Module: `frameworks/base`

#### File: `packages/NetworkSecurityConfig/platform/.../XmlConfigSource.java`
* Add parsers for `<crl-checking-enabled>` and `<crl-endpoint-whitelist>`.
* Extract subdomain matching properties (`includeSubdomains`) from whitelist nodes.

#### File: `packages/NetworkSecurityConfig/platform/.../NetworkSecurityConfig.java`
* Add internal member variables, builders, and getter accessors for:
  * `boolean mCrlCheckingEnabled`
  * `Set<Domain> mCrlEndpointWhitelist`

---

### Module: `external/conscrypt`

#### File: `nsc/.../android/security/net/config/NetworkSecurityTrustManager.java`
* Modify the `checkRevocation` method to intercept verification paths:
  1. Retrieve the `NetworkSecurityConfig` matching the peer hostname.
  2. If `crl-checking-enabled` is true, extract the CRL Distribution Points (CDP) from the leaf certificate.
  3. Validate that the CDP host matches the domain patterns defined in `crl-endpoint-whitelist`.
  4. If validation fails, abort the handshake immediately.
  5. Connect to `cert-manager-system` via AIDL (`INiapCertManager`) and call a new method:
     `ParcelFileDescriptor fetchCrl(String urlString)`

#### File: `nsc/.../com/android/niap/cert/manager/INiapCertManager.aidl`
* Add a new AIDL method declaration to support out-of-band CRL fetching:
  ```aidl
  ParcelFileDescriptor fetchCrl(String url);
  ```
