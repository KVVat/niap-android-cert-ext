/*
 * Copyright 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.example.plugin.fiax509

import org.example.plugin.utils.ADSRPTestWatcher
import org.example.plugin.utils.TestAssertLogger
import org.example.plugin.utils.SFR
import org.example.plugin.utils.SFRCheckList
import org.example.plugin.utils.*
import org.example.project.JUnitBridge
import com.malinskiy.adam.request.shell.v1.ShellCommandRequest
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test
import org.junit.rules.ErrorCollector
import org.junit.rules.TestName
import org.junit.rules.TestWatcher
import org.example.project.adb.rules.AdbDeviceRule
import com.malinskiy.adam.AndroidDebugBridgeClient
import java.io.File
import org.hamcrest.core.IsEqual

import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.RecordedRequest
import okio.Buffer

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.DistributionPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

import com.malinskiy.adam.request.misc.FetchHostFeaturesRequest
import com.malinskiy.adam.request.sync.v2.PushFileRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import java.security.cert.X509Certificate
import java.security.cert.X509CRL
import java.util.Date
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.KeyManagerFactory

@SFR("FIA_X509_EXT", "Verify out-of-band CRL fetching and whitelist bypass", category = "network")
class NiapCrlTest {

    companion object {
        @BeforeClass
        @JvmStatic
        fun setupCheckList() {
            Security.addProvider(BouncyCastleProvider())
            SFRCheckList.register("FIA_X509_EXT.1.2", "Verify CRL out-of-band fetching and whitelisting")
        }
    }

    @get:Rule
    val adb = AdbDeviceRule()
    private val client: AndroidDebugBridgeClient by lazy { adb.adb }

    @get:Rule
    val watcher: TestWatcher by lazy { ADSRPTestWatcher(adb) }
    @get:Rule
    val testname: TestName = TestName()

    private val a: TestAssertLogger by lazy { TestAssertLogger(testname) }
    @get:Rule
    val errs: ErrorCollector = ErrorCollector()

    private var crlServer: MockWebServer? = null
    private var targetServer: MockWebServer? = null
    private var caCert: X509Certificate? = null

    @Before
    fun setUp() {
        // Stop target application in case it is running
        runBlocking {
            client.execute(ShellCommandRequest("am force-stop com.example.niap.strictbrowser"), adb.deviceSerial)
            client.execute(ShellCommandRequest("su 0 logcat -c"), adb.deviceSerial)
        }
    }

    @After
    fun tearDown() {
        val serial = adb.deviceSerial
        runBlocking {
            // Unmount overlay system CA store to restore original state cleanly
            client.execute(ShellCommandRequest("su 0 umount /system/etc/security/cacerts/"), serial)
            client.execute(ShellCommandRequest("su 0 reverse --remove-all"), serial)
            client.execute(ShellCommandRequest("rm -rf /data/local/tmp/cacerts /data/local/tmp/*.0"), serial)
        }
        crlServer?.shutdown()
        targetServer?.shutdown()
    }

    @Test
    fun testCrlCheckSuccess() {
        log("Starting testCrlCheckSuccess...")
        
        val caKeyPair = generateKeyPair()
        val rootCert = generateCaCertificate(caKeyPair)
        caCert = rootCert

        val leafKeyPair = generateKeyPair()
        
        // Use 127.0.0.1 for the CRL endpoint because it is explicitly whitelisted in the app's config
        val crlUrl = "http://127.0.0.1:8080/ca.crl"
        val leafCert = generateLeafCertificate(leafKeyPair, caKeyPair, rootCert, crlUrl, "localhost")

        // Generate a CRL showing the leaf certificate is VALID (not revoked)
        val crl = generateCrl(caKeyPair, rootCert, emptyList())

        // Start mock CRL HTTP server on port 8080 (whitelisted port and host)
        crlServer = MockWebServer().apply {
            dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    if (request.path == "/ca.crl") {
                        log("Mock CRL Server received request: ${request.path}")
                        return MockResponse()
                            .setResponseCode(200)
                            .setHeader("Content-Type", "application/pkix-crl")
                            .setBody(Buffer().write(crl.encoded))
                    }
                    return MockResponse().setResponseCode(404)
                }
            }
            start(8080)
        }

        // Start mock HTTPS target server on port 8443
        targetServer = MockWebServer().apply {
            useHttps(createSslContext(leafCert, leafKeyPair.private, rootCert).socketFactory, false)
            enqueue(MockResponse().setResponseCode(200).setBody("TARGET_SITE_ACCESSED"))
            start(8443)
        }

        val serial = adb.deviceSerial
        runBlocking {
            // Reverse port forwards
            client.execute(ShellCommandRequest("reverse tcp:8080 tcp:8080"), serial)
            client.execute(ShellCommandRequest("reverse tcp:8443 tcp:8443"), serial)
            
            // Inject Root CA
            injectSystemCa(rootCert, serial)
        }

        // Run verification test
        val resp = runBrowserTest("https://localhost:8443/")
        log("Logs: ${resp.workerLogs}")

        // We expect connection success because:
        // 1. Root CA is trusted (injected as System CA)
        // 2. CRL checking is enabled, leaf has CDP pointing to 127.0.0.1:8080/ca.crl
        // 3. 127.0.0.1 is in the crl-endpoint-whitelist
        // 4. The fetched CRL does not revoke the leaf certificate.
        errs.checkThat(a.msg("SSL handshake should succeed with valid whitelisted CRL"), 
            resp.workerLogs.contains("NIAP validation passed"), IsEqual(true))
        
        SFRCheckList.pass("FIA_X509_EXT.1.2")
    }

    @Test
    fun testCrlCheckBlockedByWhitelist() {
        log("Starting testCrlCheckBlockedByWhitelist...")
        
        val caKeyPair = generateKeyPair()
        val rootCert = generateCaCertificate(caKeyPair)
        caCert = rootCert

        val leafKeyPair = generateKeyPair()
        
        // Use crl.untrusted.com for the CRL endpoint. This host is NOT whitelisted in the app's config!
        val crlUrl = "http://crl.untrusted.com:8080/ca.crl"
        val leafCert = generateLeafCertificate(leafKeyPair, caKeyPair, rootCert, crlUrl, "localhost")

        // Start mock HTTPS target server on port 8443
        targetServer = MockWebServer().apply {
            useHttps(createSslContext(leafCert, leafKeyPair.private, rootCert).socketFactory, false)
            enqueue(MockResponse().setResponseCode(200).setBody("TARGET_SITE_ACCESSED"))
            start(8443)
        }

        val serial = adb.deviceSerial
        runBlocking {
            client.execute(ShellCommandRequest("reverse tcp:8443 tcp:8443"), serial)
            injectSystemCa(rootCert, serial)
        }

        // Run verification test
        val resp = runBrowserTest("https://localhost:8443/")
        log("Logs: ${resp.workerLogs}")

        // We expect connection failure because:
        // 1. CRL checking is enabled.
        // 2. Leaf certificate has CDP pointing to crl.untrusted.com.
        // 3. crl.untrusted.com is NOT whitelisted in crl-endpoint-whitelist.
        // 4. The platform trust manager throws a CertPathValidatorException and blocks the handshake.
        errs.checkThat(a.msg("SSL handshake should fail because CRL endpoint is not whitelisted"), 
            resp.workerLogs.contains("is not whitelisted in Network Security Config"), IsEqual(true))
        errs.checkThat(a.msg("SSL handshake should fail"), 
            resp.workerLogs.contains("SSLHandshakeException"), IsEqual(true))
        
        SFRCheckList.pass("FIA_X509_EXT.1.2")
    }

    @Test
    fun testCrlCheckRevokedCertificate() {
        log("Starting testCrlCheckRevokedCertificate...")
        
        val caKeyPair = generateKeyPair()
        val rootCert = generateCaCertificate(caKeyPair)
        caCert = rootCert

        val leafKeyPair = generateKeyPair()
        
        val crlUrl = "http://127.0.0.1:8080/ca.crl"
        val leafCert = generateLeafCertificate(leafKeyPair, caKeyPair, rootCert, crlUrl, "localhost")

        // Generate a CRL that explicitly REVOKES the leaf certificate's serial number!
        val crl = generateCrl(caKeyPair, rootCert, listOf(leafCert.serialNumber))

        // Start mock CRL HTTP server on port 8080
        crlServer = MockWebServer().apply {
            dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    if (request.path == "/ca.crl") {
                        log("Mock CRL Server received request: ${request.path}")
                        return MockResponse()
                            .setResponseCode(200)
                            .setHeader("Content-Type", "application/pkix-crl")
                            .setBody(Buffer().write(crl.encoded))
                    }
                    return MockResponse().setResponseCode(404)
                }
            }
            start(8080)
        }

        // Start mock HTTPS target server on port 8443
        targetServer = MockWebServer().apply {
            useHttps(createSslContext(leafCert, leafKeyPair.private, rootCert).socketFactory, false)
            enqueue(MockResponse().setResponseCode(200).setBody("TARGET_SITE_ACCESSED"))
            start(8443)
        }

        val serial = adb.deviceSerial
        runBlocking {
            client.execute(ShellCommandRequest("reverse tcp:8080 tcp:8080"), serial)
            client.execute(ShellCommandRequest("reverse tcp:8443 tcp:8443"), serial)
            injectSystemCa(rootCert, serial)
        }

        // Run verification test
        val resp = runBrowserTest("https://localhost:8443/")
        log("Logs: ${resp.workerLogs}")

        // We expect connection failure because:
        // 1. CRL checking is enabled, leaf has CDP pointing to 127.0.0.1:8080/ca.crl
        // 2. 127.0.0.1 is in the whitelist.
        // 3. The fetched CRL revokes the leaf certificate.
        // 4. Validation fails.
        errs.checkThat(a.msg("SSL handshake should fail because certificate is revoked in CRL"), 
            resp.workerLogs.contains("Certificate has been revoked"), IsEqual(true))
        errs.checkThat(a.msg("SSL handshake should fail"), 
            resp.workerLogs.contains("SSLHandshakeException"), IsEqual(true))
        
        SFRCheckList.pass("FIA_X509_EXT.1.2")
    }

    private fun runBrowserTest(testurl: String): TestResult {
        var workerLogsStr = ""
        val serial = adb.deviceSerial

        runBlocking {
            // Build and Install strict-browser-app
            // Wait, the APK should already be compiled by our JUnit run task
            val apkName = "strict-browser-app-debug.apk"
            val appApk = File(JUnitBridge.resourceDir, apkName)
            val ret = AdamUtils.installApk(client, serial, appApk, true)
            Assert.assertTrue("Failed to install strict-browser-app: $ret", ret.startsWith("SUCCESS") || ret.startsWith("Success"))

            client.execute(ShellCommandRequest("am force-stop com.example.niap.strictbrowser"), serial)
            Thread.sleep(1000)
            
            log("Launching strict-browser-app targeting: $testurl")
            val cmd = "am start -a android.intent.action.MAIN -n com.example.niap.strictbrowser/.MainActivity -e openurl '$testurl'"
            client.execute(ShellCommandRequest(cmd), serial)

            // Wait for handshake and logging
            Thread.sleep(6000)
            
            // Read Logcat output to inspect platform NetworkSecurityTrustManager and Conscrypt logs
            val logcatResult = client.execute(ShellCommandRequest("su 0 logcat -d"), serial)
            val logcatOutput = String(logcatResult.stdout)
            
            // Filter logs by tags that our platform code and browser log with
            workerLogsStr = logcatOutput.split("\n")
                .filter { it.contains("NetworkSecurityTrustManager") || it.contains("Conscrypt") || it.contains("StrictBrowser") || it.contains("SSLHandshakeException") }
                .joinToString("\n")
        }
        return TestResult(workerLogsStr)
    }

    // --- Cryptographic and Helper Methods ---

    private fun generateKeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC", "BC")
        kpg.initialize(384, SecureRandom())
        return kpg.generateKeyPair()
    }

    private fun generateCaCertificate(caKeyPair: KeyPair): X509Certificate {
        val issuer = X500Name("CN=NiapMockRootCA,O=Google,C=US")
        val serial = BigInteger.valueOf(System.currentTimeMillis())
        val notBefore = Date(System.currentTimeMillis() - 1000L * 60 * 60 * 24) // Yesterday
        val notAfter = Date(System.currentTimeMillis() + 1000L * 60 * 60 * 24 * 365) // 1 Year

        val builder = JcaX509v3CertificateBuilder(
            issuer, serial, notBefore, notAfter, issuer, caKeyPair.public
        )

        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))

        val signer = JcaContentSignerBuilder("SHA384withECDSA").setProvider("BC").build(caKeyPair.private)
        return JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer))
    }

    private fun generateLeafCertificate(
        leafKeyPair: KeyPair,
        caKeyPair: KeyPair,
        caCert: X509Certificate,
        crlUrl: String,
        dnsName: String
    ): X509Certificate {
        val issuer = X500Name(caCert.subjectX500Principal.name)
        val subject = X500Name("CN=$dnsName,O=Google,C=US")
        val serial = BigInteger.valueOf(System.currentTimeMillis() + 1)
        val notBefore = Date(System.currentTimeMillis() - 1000L * 60 * 60 * 24)
        val notAfter = Date(System.currentTimeMillis() + 1000L * 60 * 60 * 24 * 30) // 30 days

        val builder = JcaX509v3CertificateBuilder(
            issuer, serial, notBefore, notAfter, subject, leafKeyPair.public
        )

        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment))
        
        val san = GeneralNames(GeneralName(GeneralName.dNSName, dnsName))
        builder.addExtension(Extension.subjectAlternativeName, false, san)

        // CDP Extension
        val gn = GeneralName(GeneralName.uniformResourceIdentifier, crlUrl)
        val dpn = DistributionPointName(GeneralNames(gn))
        val distPoint = DistributionPoint(dpn, null, null)
        val cdp = CRLDistPoint(arrayOf(distPoint))
        builder.addExtension(Extension.cRLDistributionPoints, false, cdp)

        val signer = JcaContentSignerBuilder("SHA384withECDSA").setProvider("BC").build(caKeyPair.private)
        return JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer))
    }

    private fun generateCrl(
        caKeyPair: KeyPair,
        caCert: X509Certificate,
        revokedSerials: List<BigInteger>
    ): X509CRL {
        val thisUpdate = Date()
        val nextUpdate = Date(System.currentTimeMillis() + 1000L * 60 * 60 * 24) // 24 hours later

        val builder = JcaX509v2CRLBuilder(caCert, thisUpdate)
        builder.setNextUpdate(nextUpdate)

        for (serial in revokedSerials) {
            builder.addCRLEntry(serial, thisUpdate, 0) // 0 = unspecified
        }

        val signer = JcaContentSignerBuilder("SHA384withECDSA").setProvider("BC").build(caKeyPair.private)
        return JcaX509CRLConverter().setProvider("BC").getCRL(builder.build(signer))
    }

    private fun getOpenSslSubjectHash(cert: X509Certificate): String {
        val principal = cert.subjectX500Principal
        val derBytes = principal.encoded
        val sha1 = MessageDigest.getInstance("SHA-1").digest(derBytes)
        val hashVal = ((sha1[3].toInt() and 0xFF) shl 24) or
                      ((sha1[2].toInt() and 0xFF) shl 16) or
                      ((sha1[1].toInt() and 0xFF) shl 8) or
                       (sha1[0].toInt() and 0xFF)
        return String.format("%08x", hashVal)
    }

    private fun injectSystemCa(caCert: X509Certificate, serial: String) {
        runBlocking {
            val hash = getOpenSslSubjectHash(caCert)
            val certFile = File(JUnitBridge.resourceDir, "$hash.0")
            certFile.writeBytes(caCert.encoded)
            
            val remotePath = "/data/local/tmp/$hash.0"
            
            val features = client.execute(FetchHostFeaturesRequest(), serial)
            val channel = client.execute(
                PushFileRequest(certFile, remotePath, supportedFeatures = features),
                CoroutineScope(Dispatchers.IO),
                serial = serial
            )
            for (progress in channel) {}
            
            // Mounting writeable tmpfs memory filesystem over the read-only system cacerts
            val script = """
                mkdir -p /data/local/tmp/cacerts
                cp /system/etc/security/cacerts/* /data/local/tmp/cacerts/
                cp $remotePath /data/local/tmp/cacerts/
                mount -t tmpfs tmpfs /system/etc/security/cacerts/
                cp /data/local/tmp/cacerts/* /system/etc/security/cacerts/
                chown root:root /system/etc/security/cacerts/*
                chmod 644 /system/etc/security/cacerts/*
                echo "CA_INJECT_SUCCESS"
            """.trimIndent()
            
            val res = client.execute(ShellCommandRequest("su 0 sh -c '$script'"), serial)
            val output = String(res.stdout)
            Assert.assertTrue("Failed to inject system CA: $output", output.contains("CA_INJECT_SUCCESS"))
        }
    }

    private fun createSslContext(leafCert: X509Certificate, leafPrivateKey: java.security.PrivateKey, caCert: X509Certificate): SSLContext {
        // KeyStore containing leaf cert and private key
        val keyStore = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType())
        keyStore.load(null, null)
        keyStore.setKeyEntry("private-key", leafPrivateKey, charArrayOf(), arrayOf(leafCert, caCert))

        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(keyStore, charArrayOf())

        // TrustStore containing Root CA
        val trustStore = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType())
        trustStore.load(null, null)
        trustStore.setCertificateEntry("ca-cert", caCert)

        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(trustStore)

        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(kmf.keyManagers, tmf.trustManagers, SecureRandom())
        return sslContext
    }

    data class TestResult(val workerLogs: String)
}
