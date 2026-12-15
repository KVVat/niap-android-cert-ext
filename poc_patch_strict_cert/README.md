# Strict Certificate Profile (`android-strict-cert`) Patches for Android 26Q2

This directory contains the minimal, Conscrypt-only patch series implementing `<security-profile name="android-strict-cert"/>` and `<crl-domains>` in Android 26Q2 (`shiba-trunk_staging-userdebug`).

## Key Architecture Findings

- **`RELEASE_CONSCRYPT_NSC=true`** on `shiba-trunk_staging-userdebug` (and `stallion-trunk_staging-userdebug`): `frameworks/base/packages/NetworkSecurityConfig` is disabled (`enabled: false`), and `external/conscrypt/nsc` is the active Network Security Config implementation.
- **Conscrypt-only change set**: zero modifications to `frameworks/base` or `libcore`.
- **EST decoupled**: all EST client enrollment / remote signing code has been split onto branch `feature/est-enrollment` (`poc_patch_est/`). Out-of-band CRL fetching uses its own minimal AIDL interface (`android.security.net.config.crl.ICrlFetcher`).
- **Aconfig-gated**: all behavior is gated behind `com.android.org.conscrypt.net.flags.strict_cert_profile`, enabled in `trunk_staging` by `build_release.patch`.
- **No APK import in Conscrypt**: `external/conscrypt/Android.bp` no longer imports `CertManagerGoogle.apk`. For a production platform proposal, the out-of-band CRL fetcher should be packaged as a dedicated system service (e.g., in `frameworks/base` or `packages/modules/Connectivity` / `NetworkStack`) rather than an imported APK in Conscrypt.

## Patch Series (4 CLs in `external/conscrypt` + 1 flag value in `build/release`)

| Patch | Repo | Summary | Production LOC (excl. `repackaged/` & tests) |
|---|---|---|---|
| `0001-NSC-parse-android-strict-cert-profile-and-plumb-stri.patch` | `external/conscrypt` | Parse `<security-profile name="android-strict-cert"/>` and `<crl-domains>`, exclude `UserCertificateSource`, plumb policy along CT path, add `strict_cert_profile` aconfig flag | +207 / -2 |
| `0002-Conscrypt-add-strict-chain-strength-check-for-androi.patch` | `external/conscrypt` | Add `ChainStrengthAnalyzer.checkStrict()` (RSA >= 3072, EC P-384/P-521, SHA-384/512 across untrusted chain) | +59 / -1 |
| `0003-Conscrypt-add-StrictCertProfilePKIXCertPathChecker-f.patch` | `external/conscrypt` | Add `StrictCertProfilePKIXCertPathChecker` (non-CA leaf, mandatory AKID/SKID/KeyUsage/serverAuth EKU, prohibited TLD wildcards) | +120 / -0 |
| `0004-Conscrypt-add-hard-fail-CRL-revocation-checker-and-I.patch` | `external/conscrypt` | Add `StrictCertRevocationChecker`, `CrlFetcherClient`, and `ICrlFetcher.aidl` (stapled OCSP + hard-fail out-of-band CRL for declared `<crl-domains>`) | +401 / -0 |
| `build_release.patch` | `build/release` | Enable `strict_cert_profile` in `trunk_staging` | +6 / -0 |

## How to Apply

```bash
cd <platform-tree>/external/conscrypt
git am <repo>/poc_patch_strict_cert/000*.patch

cd <platform-tree>/build/release
git am <repo>/poc_patch_strict_cert/build_release.patch
```

## Build & Verify

```bash
cd <platform-tree>
source build/envsetup.sh
lunch shiba-trunk_staging-userdebug
m dist
```

After flashing `shiba` (e.g. via `cli-flash-station`) and installing `cert-manager-system` (which exports `CrlFetcherService` for `android.security.net.config.crl.FETCH_CRL`), run the 13-case OS verification matrix from this repository:

```bash
SERIAL=33171FDJH000F7 tools/tls-lab-repro/run_os_matrix.sh
```
