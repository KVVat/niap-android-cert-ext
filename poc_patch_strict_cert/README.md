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
m
# Package for flashing (the m dist output cannot be installed on Android 17 custom builds):
mkdir -p ~/pack_work && cd ~/pack_work
~/AndroidStudioProjects/cli-flash-station/dist/bin/flash-station pack \
  --dir <platform-tree>/out/target/product/shiba -o ~/pack_work/<yyyyMMdd>_shiba_<purpose>.zip
```

After flashing `shiba` with `cli-flash-station` (see `AGENTS.md` §8 on `main`: package the build with `flash-station pack`, never the `m dist` output), install `cert-manager-system` as a privileged system app. It exports `CrlFetcherService` for `android.security.net.config.crl.FETCH_CRL`. The exact `adb` steps are in the header of `tools/tls-lab-repro/run_os_matrix.sh`: `disable-verity`, `remount`, push to `/system/priv-app/CertManagerSystem/`, then reboot. Unlock the device once after the reboot, then run the 13-case OS verification matrix from this repository:

```bash
SERIAL=33171FDJH000F7 tools/tls-lab-repro/run_os_matrix.sh
```

Result on 2026-12-15 (`shiba`, `CP2A.260805.005` userdebug with these patches, stock hidden-API policy): **13 / 13 passed**. Every failure case is rejected for its intended reason (CRL revocation of leaf and intermediate, chain strength, AKID/SKID/KU, prohibited wildcard, undeclared CRL domain, unreachable CRL). The success cases complete over TLS 1.3, including one with a stapled OCSP response plus CRLs. The run logged no hidden-API accesses from `cert-manager-system` or `strict-browser-app`. The test app's network security config sets `cleartextTrafficPermitted="false"` everywhere. The HTTP CRLs are fetched out of band by `cert-manager-system`, so the app needs no cleartext permission. This is unlike the app-level library, where the app must permit cleartext for its CRL hosts.

`cert-manager-system` implements the `ICrlFetcher` binder by hand (same descriptor and transaction layout) instead of bundling the AIDL-generated class. The Conscrypt APEX ships `android.security.net.config.crl.ICrlFetcher` on the boot class path, so an app-bundled copy resolves to the hidden platform class and is blocked (`NoSuchMethodError` on `Stub.<init>`). For a platform proposal, the fetcher should be a system service instead (see the packaging note above).
