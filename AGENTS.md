# Project Knowledge for Agent Execution

This document contains architectural context, workflows, and guidelines for LLM agents to develop, run, and verify security test cases in this repository.

---

## ⚠️ Crucial Context Distinction: OS-Level vs. App-Level Modes (Do Not Mix!)

This repository contains **two completely separate implementation tracks** for NIAP compliance. As an AI agent, you must **NEVER** confuse the source files, configurations, or target build tasks between these two contexts:

| Track / Context | OS-Level Platform Integration (Patched OS) | App-Level Fallback Library (Stock OS) |
| :--- | :--- | :--- |
| **Primary Target** | Custom OS builds (e.g., 26Q2 `shiba` userdebug) with platform patches. | Standard, unmodified retail Android devices. |
| **Enforcement Layer**| Patched Android OS Framework & Conscrypt (transparently). | Custom client library (`cert-lib`) bundled inside the app. |
| **Core Modules** | `poc_patch_for_26q2`, `cert-manager-system`, `cert-testapp-system`, `strict-browser-app` | `cert-lib`, `cert-manager`, `cert-test-app`, `validator-test-app` |
| **Config Style** | Declarative `<security-profile name="niap-strict">` in standard `network-security-config.xml`. | Custom configuration XML parsed by `cert-lib`. |
| **Service Daemon** | `cert-manager-system` (Privileged platform-signed system app). | `cert-manager` (Standard third-party foreground service). |

### Actionable Rules for AI Agents:
1. **Never reference the wrong directory**: If a task asks you to debug or verify the platform-level strict mTLS/EST enrollment, do **NOT** modify or inspect the files in `cert-manager` or `cert-test-app`. You must edit or reference `cert-manager-system` or `cert-testapp-system`.
2. **Build Output Naming & Track Selection**:
   - App-level modules copy their debug APKs to the runner as `cert-manager-debug.apk` (`cert-manager`) and `cert-test-app-debug.apk` (`cert-test-app`).
   - Platform-track modules copy their debug APKs under distinct names: `cert-manager-system-debug.apk` (`cert-manager-system`) and `cert-testapp-system-debug.apk` (`cert-testapp-system`).
   - Pass `-PskipTestbedCopy=true` for standalone builds or CI runs so Gradle does not copy APKs into `testbed-core/composeApp/resources/`.
   - **Always double check which Gradle build task you run!** Mixing up tracks will deploy or verify the wrong implementation.
3. **Understand which network security config is active**:
   - In the **OS-Level track**, the platform's Network Security Config parser is patched to natively understand `<security-profile name="niap-strict">` (demonstrated in `strict-browser-app`).
   - In the **App-Level track**, standard Android network security config does not support this tag; instead, `cert-lib` parses its own custom XML or operates programmatically.
4. **Privileged System App Rule**: `cert-manager-system` runs as a platform-signed privileged app. Never apply `<security-profile name="niap-strict">` to its own config. It must maintain standard TLS posture to communicate with system components.

---

## 1. Starting and Stopping TestBed Core (MCP Server)
This project integrates with a desktop-based automation runner and MCP server hosted by the `testbed-core` application on port `11452` (`localhost:11452`). The server must be active for the agent to interface with physical devices or emulators.

### How to Start the Server
Open a separate terminal window, navigate to the `testbed-core` repository directory, and start the desktop program:

```bash
cd ../testbed-core
./gradlew :composeApp:run
```

### How to Stop (Kill) the Server
To prevent port collisions, dual-instance conflicts, or general socket errors (`Address already in use`), identify and force-kill any running processes holding port `11452`. It is recommended to perform this cleanup before launching automated runs:

```bash
# Force-kill processes listening on port 11452
lsof -t -i :11452 | xargs kill -9
```

---

## 2. Referencing Security Documents (MDFPP-CC)
To ensure test accuracy and compliance with security requirements, review the target criteria documented under the `docs/` folder (such as [FIA_XCU_EXT.1.md](docs/FIA_XCU_EXT.1.md) or related Common Criteria files). 

If the document references are empty or need to be synchronized with the remote requirements repository, run:

```bash
git submodule update --init --recursive
```

---

## 3. Document-Driven Test Development (Supreme Directive)
The core operating principle of this project is **strict adherence of test implementations to the security requirements documents**:
* Before generating or modifying any JUnit test suites, the LLM agent **must** read the relevant functional requirements and test case evaluation criteria from the target files in the `docs/` folder.
* The written JUnit test assertions must align perfectly with the Pass/Fail decision boundaries defined in the criteria.

---

## 4. Test Development and Execution Workflow
When developing and running security test suites, follow this structured workflow (refer to the main tool references for deeper API mechanics):

1. **Requirements Reference**: Retrieve target specifications from the target documents in `docs/`.
2. **Test Generation**: Author the Kotlin/Java test suites inside the `agent-test` module (e.g., under `org.example.plugin.fiax509`). Ensure all log entries adhere to the logging design patterns (using helpers like `logi` or `logp`).
3. **Compilation and Loading**:
   * Compile the JUnit plugin JAR:
     ```bash
     ./gradlew :agent-test:jar
     ```
   * Invoke the `junit_test_reload` MCP tool to notify the server and load the newly compiled test definitions.
4. **Execution and Monitoring**:
   * Trigger execution using the `junit_test_execute` MCP tool (passing target class and method arguments).
   * Poll `junit_test_receive` to stream log messages in real-time and capture structural exit states (Pass/Fail reports and stack traces).

---

## 5. Automation MCP Tools & Specifications
The following MCP tools are exposed by the `testbed-core` interface for automated workflow execution:

* **`junit_test_reload`**: Reloads and updates the JUnit plugin JAR context on the server.
* **`junit_test_list`**: Returns a list of all current tests loaded in the environment (as a JSON array).
* **`junit_test_execute`**: Accepts a class name and optional method identifier to begin execution.
* **`junit_test_receive`**: Retrieves current logs (`status: "Running"`) or finalized structural details (`status: "Finished"`, Pass/Fail indicator, exception details).

> [!NOTE]
> `junit_test_receive` supports active streaming. For long-running operations (e.g., processes taking over 2 minutes), safely poll `junit_test_receive` to track task execution progress.

---

## 6. Utilizing Timers for Passive Wait States
When the agent is required to enter a wait state (e.g. waiting for a compilation step, a background script, or multi-stage device deployments to complete), **always schedule a 60-second timer using the `schedule` tool** rather than generating repeated active prompt-and-response loops. This saves token budgets and resources.

---

## 7. Configuring the Local EST Test Server (libest)
For testing security certificate acquisitions (EST protocol) and client-side mutual TLS actions, run a local mock container based on **Cisco libest** and NGINX (configured under `est-server/`).
* See [est-server/README.md](est-server/README.md) for full docker deployment guidelines.
* Ensure the environment signature algorithm is configured to **SHA-384** (via `EST_CERT_PROFILE=niap`) to properly satisfy Common Criteria / NIAP verification criteria during automated runs.

---

*** DONT USE AOSP BUILD ****
*** DONT USE AOSP BUILD ****
*** DONT USE AOSP BUILD ****
*** DONT USE AOSP BUILD ****
*** DONT USE AOSP BUILD ****
*** DONT USE AOSP BUILD ****
*** DONT USE AOSP BUILD ****
*** DONT USE AOSP BUILD ****

## 8. Custom Platform Build, Packaging & Flash (Pixel devices)
When testing platform modifications (like Network Security Config parsing in Conscrypt) on a physical Pixel device (e.g. `shiba` / Pixel 8, `stallion` / Pixel 10a), build the full OS with the correct internal target to prevent "Your device is corrupt" (AVB dm-verity) errors. All evaluated configurations are the 26Q2 release (workstation tree `~/android-26Q2`).

1. **Correct Lunch Target**: Always use the internal target `<device>-trunk_staging-userdebug` (e.g. `shiba-trunk_staging-userdebug`, `stallion-trunk_staging-userdebug`). **Never use `aosp_*` targets** (e.g. `aosp_shiba`, `aosp_stallion`). They lack the proprietary vendor configs and signatures, so they fail to boot when flashed over internal builds.
2. **Build Command**:
   ```bash
   source build/envsetup.sh
   lunch shiba-trunk_staging-userdebug
   m
   ```
   The images (`super.img`, `boot.img`, `fastboot-info.txt`, and so on) are generated under `out/target/product/<device>/`.
3. **Packaging with cli-flash-station (never the `m dist` output)**: Since Android 17, custom builds can generally be installed only with the local flashstation bundled with the build. Image packages from `m dist` (e.g. `out/dist/<device>-img-*.zip`) cannot be installed. The user developed **cli-flash-station** (`~/AndroidStudioProjects/cli-flash-station` on the workstation) to reproduce that flashing environment locally, and distributes the images packaged with it. Create the archive from a scratch work directory, because the tool stages files under `./.cache/`:
   ```bash
   mkdir -p ~/pack_work && cd ~/pack_work
   ~/AndroidStudioProjects/cli-flash-station/dist/bin/flash-station pack \
     --dir ~/android-26Q2/out/target/product/<device> \
     -o ~/pack_work/<yyyyMMdd>_<device>_<purpose>.zip
   ```
   Check the result with `unzip -l` and `unzip -tq`. Like the existing archives, it must contain the monolithic `super.img`, the boot, vbmeta and firmware images, `fastboot-info.txt`, `android-info.txt` and `MANIFEST.txt`.
4. **Publishing**: Copy only that archive to the Google Drive mount at `/usr/local/google/home/wkouki/DriveFileStream/My Drive/android_security_key_dump_image/<release>/<device>/` (e.g. `26Q2/shiba/`). Name it so that its purpose is clear (e.g. `20261215_shiba_android-strict-cert-poc.zip`). Never copy OS images into a Git repository.
5. **Flashing**: The agent **must never** execute fastboot or flashing commands. Flashing the physical device is the sole responsibility of the user, who runs `flash-station flash --zip <archive>` locally. Flashing a build older than the one on the device (a downgrade) needs a data wipe.

---

## 9. POC Proposal & Reviewer Feedback Insights
When designing and discussing the `niap-strict` NetworkSecurityConfig profile with Android platform reviewers, remember these critical architectural decisions:

1. **Per-App Scoping**: The `<security-profile name="niap-strict">` and `<est-server>` settings are strictly scoped **per-app** via the `network-security-config.xml`. They do NOT globally override the Android OS TLS behavior.
2. **Dynamic Revocation Fetching vs. Static Resources**: MDF PP (`FIA_X509_EXT.1.2`, `1.4`) requires the platform to dynamically read the exact CRL/OCSP endpoints (CDP/AIA extensions) from the server's certificate during the TLS handshake and fetch them over the network. Shipping static revocation files inside the app's `res/raw/` is non-compliant because revocation lists have very short lifespans.
3. **Out-of-band Plaintext CRL Fetching**: Fetching CRL over HTTP is an industry standard (RFC 6960) to avoid HTTPS chicken-and-egg loops. Because an app setting `cleartextTrafficPermitted="false"` blocks standard Java CRL fetches (tracked in b/218682652), we MUST fetch CRL out-of-band via a system service to safely bypass the app's restriction.
4. **Trust Anchors (`@raw` vs `user`)**: While user-installed certificates (`src="user"`) are blocked by the strict profile to prevent local MITM risks, developer-embedded certificates (`src="@raw/..."`) are treated as "Embedded CA" under MDF PP and are fully permitted alongside system trust anchors.
5. **Exception Handling Design**: We DO NOT create new API exception subclasses (like `NiapCertificateException`) because standard HTTP clients (like OkHttp) wrap them in `SSLHandshakeException` anyway. Instead, we throw standard `CertPathValidatorException` with extremely detailed String messages so developers can clearly identify NIAP rule violations in Logcat.
6. **TLS 1.3-only servers on API ≤ 36 (App-Level track, agreed answer)**: Not supported. Before API 37 there is no public API to read a TLS 1.3 stapled OCSP response, so `cert-lib` pins TLS 1.2 on API ≤ 36. TLS 1.3-only servers are still rare (almost every public server also accepts TLS 1.2), but post-quantum key exchange and CNSA 2.0 require TLS 1.3, so this limit grows over time. If a deployment absolutely must reach TLS 1.3-only servers on API ≤ 36, the one idea we offer is bundling the unbundled Conscrypt library, on an unsupported / no-warranty basis (it replaces the platform crypto module, so it is outside the evaluated configuration). Do **not** propose online OCSP fetching as an API ≤ 36 fallback. Hidden APIs are not an option for third-party apps (blocked on stock Android 16); the real fix is OS integration.
7. **Revocation direction (agreed position)**: The OCSP-stapling-only design is a constraint that comes from the NIAP requirements. For today's web, where CAs are retiring OCSP (e.g. Let's Encrypt in 2025), a platform-distributed CRL cache is the better-fitting approach (OS-Level track; see branch `feature/crl-oob-fetching`).

---

## 10. System Apps vs Third-Party Apps (`cert-manager-system`)
**CRITICAL RULE**: The `cert-manager-system` is a Privileged System App. You must **NOT** configure its `network_security_config.xml` to use `<security-profile name="niap-strict">`. The NIAP strict TLS profile is intended strictly for third-party/user-installed applications (like `cert-test-app`). System services should maintain their standard network security posture.

**Hidden-API rule for privileged apps (lesson learned 2026-12-15)**: Being a privileged app does not exempt code from hidden-API enforcement. Only signing with the platform key does. When `cert-manager-system` is installed with `adb push` into `/system/priv-app/` (debug-signed, as in the current OS-track setup), it runs in the normal `app` hidden-API domain.
- Never bundle a class with the same fully qualified name as a class on the boot class path, for example an AIDL interface that the patched Conscrypt module also defines, such as `android.security.net.config.crl.ICrlFetcher`. The boot class path copy wins, its members are hidden API, and the app crashes. In that case the crash is `NoSuchMethodError` on `Stub.<init>`, and logcat shows `hiddenapi: Accessing hidden method ... api=blocked`.
- To implement a binder interface that the platform defines, write the `Binder` by hand with the same interface descriptor and transaction layout (see `CrlFetcherService` on `feature/strict-cert-nsc`).
- After installing it, check `adb logcat | grep -i hiddenapi` for `com.android.niap`, as for the app-level modules (§12).
- Background: the original POC worked because it built `CertManagerGoogle.apk` into the image with `certificate: "platform"`, which puts the app in the platform domain.

---

## 11. Required Verification Environment Combination
When validating Phase 3 and beyond, based on the `niap_poc_proposal_draft.md`, the verification MUST be performed with the following specific combination:
1. **Patched OS**: The POC build flashed with the custom `NetworkSecurityConfig` modifications.
2. **`cert-manager-system`**: Must be explicitly installed as a Privileged System App (located in `/system/priv-app/`).
3. **`cert-test-app`**: Installed as a standard third-party application.
All tests must ensure this exact combination is in place.

---

## 12. Lesson Learned: Never Depend on Non-SDK (Hidden) Platform APIs in App-Level Code

**Incident (2026-12, lab resubmission work)**: To read stapled OCSP responses, the app-level library reflected on the *concrete* platform session class (`session.javaClass.getMethod("getStatusResponses")`, which resolves to the hidden `com.android.org.conscrypt.Java7ExtendedSSLSession`). All JVM unit tests passed, but on a stock-policy Android 16 device the call was denied by hidden-API enforcement (`hiddenapi: ... api=blocked ... using reflection: denied`), the exception was swallowed, and every TLS connection failed with a misleading "server did not staple an OCSP response" error. Earlier development devices most likely had hidden-API enforcement relaxed (`hidden_api_policy`), which hides this class of bug (for example, the older `NiapKeyManager` reflection into `android.security.net.config.RemotePrivateKey` can only work in that state). Evaluation labs test on stock-policy devices.

**Rules for code that must run on stock devices (App-Level track: `cert-lib`, `cert-manager`, `validator-test-app`, `cert-test-app`)**:
1. **Public SDK APIs only.** Do not use `Class.forName("com.android.…")`, `com.android.org.conscrypt.*`, `android.security.net.config.*`, `getDeclaredMethod` / `getDeclaredField` / `setAccessible` against platform classes, or any other non-SDK member.
2. **If reflection is unavoidable** (e.g. to stay compatible with older API levels), look the member up on the **public declaring type** (e.g. `ExtendedSSLSession::class.java.getMethod("getStatusResponses")`), never on `obj.javaClass` of a platform-provided object.
3. **Never swallow API-access failures** (`NoSuchMethodException`/`NoSuchMethodError`, `LinkageError`, `SecurityException`, hidden-API denials). Fail closed with a distinct, explicit error message so the real cause is visible.
4. **Verification devices must use default hidden-API enforcement.** Before any device verification, check:
   ```bash
   adb shell settings get global hidden_api_policy            # must print: null
   adb shell settings get global hidden_api_policy_pre_p_apps # must print: null
   adb shell settings get global hidden_api_policy_p_apps     # must print: null
   ```
   If any of them was relaxed for debugging, restore it with `adb shell settings delete global <key>` before testing. Never relax it on a device used for verification or for producing evidence.
5. **Scan for hidden-API usage in every device run.** Collect the app's `hiddenapi` log lines (e.g. `adb logcat -d | grep -i hiddenapi | grep -E "com.example.niap|com.android.niap"`). Any `denied` line is a test failure; `Accessing hidden ...` warnings must be removed before submission.
6. **JVM unit tests are not enough.** They do not enforce hidden-API restrictions or use the platform TLS stack. Any change touching platform TLS/crypto objects (`SSLSession`, `SSLSocket`, `SSLEngine`, JCA providers, KeyStore) is only "done" after it has been verified on a stock-policy device (e.g. with `tools/tls-lab-repro`).

> The OS-Level track is the only place where platform-private APIs may be used. That means platform patches built into the OS image, and privileged code built into the image with the platform certificate. A `cert-manager-system` installed with `adb push` is debug-signed and does not count (see §10). If shared code (e.g. `cert-lib`) needs a platform-private path for the OS-Level track, isolate it behind an explicit runtime check with a public-API fallback, and verify both on a stock-policy device and on the patched build.

**Hidden-API guard**: Two automated checks enforce these rules across the four app-level modules (`cert-lib`, `cert-manager`, `validator-test-app`, `cert-test-app`). Run the static source scanner with `tools/check-no-hidden-api.sh` (per-line exemptions require `// hidden-api-check: allow <reason>` and are printed in the report), and run Android Lint with `PrivateApi`/`DiscouragedPrivateApi`/`SoonBlockedPrivateApi`/`BlockedPrivateApi` set to errors via:
```bash
./gradlew --console=plain -PskipTestbedCopy=true \
  :cert-lib:lintDebug :validator-test-app:lintStrictDebug \
  :cert-manager:lintDebug :cert-test-app:lintDebug
```
`tools/package-submission.sh` runs both guards automatically and aborts before building artifacts if either fails.
