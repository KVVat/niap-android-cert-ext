# EST Client Certificate Enrollment Patches (`est-enrollment`)

This directory contains the EST client certificate enrollment and remote signing patches split out from the full POC (`feature/crl-oob-fetching`).

## Dependency Order

Apply `poc_patch_strict_cert/` (branch `feature/strict-cert-nsc`) first, then apply this patch on top in `external/conscrypt`:

```bash
cd <platform-tree>/external/conscrypt
git am <repo>/poc_patch_est/0001-EST-split-client-certificate-enrollment-and-remote-s.patch
```

## What Moved Here

- `nsc/src/android/security/net/config/NetworkSecurityKeyManager.java` (new)
- `nsc/src/android/security/net/config/RemotePrivateKey.java`, `RemoteSignatureSpi.java`, `RemoteSigningProvider.java` (new)
- `Platform.wrapKeyManager()` in `android/`, `platform/`, `openjdk/`, and `repackaged/platform/`
- `wrapKeyManager` hooks in `common/` and `repackaged/common/` `SSLParametersImpl.java`
- `RemoteSigningProvider` registration in `NetworkSecurityConfigProvider.java`
- `<est-server url="..."/>` parsing in `XmlConfigSource.java` and `mEstServerUrl` / `getEstServerUrl()` in `NetworkSecurityConfig.java`
- `INiapCertManager.aidl` (EST methods only; `fetchCrl` is decoupled into `ICrlFetcher.aidl` on `strict-cert-nsc`), `IEnrollmentCallback.aidl`, `IRevocationCallback.aidl`, and `niap-cert-manager-aidl` in `Android.bp`

Diff stat (`external/conscrypt`, `strict-cert-nsc..est-enrollment`): `17 files changed, 770 insertions(+), 8 deletions(-)`.
