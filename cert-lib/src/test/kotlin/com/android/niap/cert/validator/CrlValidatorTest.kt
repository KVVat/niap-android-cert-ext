/*
 * Copyright 2026 Google LLC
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

package com.android.niap.cert.validator

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.InputSource
import org.xmlpull.v1.XmlPullParser
import java.io.IOException
import java.io.StringReader
import javax.xml.parsers.DocumentBuilderFactory
import java.math.BigInteger
import java.security.Principal
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import java.security.cert.Certificate
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSessionContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager

class CrlValidatorTest {

    @After
    fun tearDown() {
        NiapTlsPolicy.resetCapabilityStateForTesting()
        CrlValidator.defaultCache.clear()
    }

    private fun loadCert(name: String): X509Certificate {
        val stream = javaClass.classLoader!!.getResourceAsStream("crl/$name")
            ?: throw IllegalStateException("Missing test fixture crl/$name")
        return stream.use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    }

    private fun loadBytes(name: String): ByteArray {
        val stream = javaClass.classLoader!!.getResourceAsStream("crl/$name")
            ?: throw IllegalStateException("Missing test fixture crl/$name")
        return stream.use { it.readBytes() }
    }

    private val allowedDomains = listOf(CrlDomainRule.parse("crl.example.test"))
    private val permitAllCleartext = CleartextPolicyChecker { true }

    // -------------------------------------------------------------------------
    // CrlDomainRule tests
    // -------------------------------------------------------------------------

    @Test
    fun crlDomainRule_exactAndSubdomainMatching() {
        val exact = CrlDomainRule.parse("CRL.Example.Test.")
        assertEquals("crl.example.test", exact.host)
        assertTrue(exact.matches("crl.example.test"))
        assertTrue(exact.matches("CRL.EXAMPLE.TEST."))
        assertFalse(exact.matches("sub.crl.example.test"))

        val sub = CrlDomainRule.parse("example.test", includeSubdomains = true)
        assertTrue(sub.matches("example.test"))
        assertTrue(sub.matches("crl.example.test"))
        assertTrue(sub.matches("a.b.example.test"))
        assertFalse(sub.matches("evil-example.test"))
        assertFalse(sub.matches("notexample.test"))
    }

    @Test
    fun crlDomainRule_ipLiteralNeverSubdomainMatches() {
        val ipRule = CrlDomainRule.parse("127.0.0.1", includeSubdomains = true)
        assertTrue(ipRule.matches("127.0.0.1"))
        assertFalse(ipRule.matches("1.127.0.0.1"))
    }

    @Test
    fun crlDomainRule_rejectsMalformedHosts() {
        val invalid = listOf("", "   ", "http://crl.example.test", "crl.example.test/a.crl", "*.example.test", "localhost:9470")
        for (raw in invalid) {
            try {
                CrlDomainRule.parse(raw)
                fail("Expected IllegalArgumentException for '$raw'")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
    }

    // -------------------------------------------------------------------------
    // XML config parsing tests
    // -------------------------------------------------------------------------

    private fun createDomPullParser(xml: String): XmlPullParser {
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(InputSource(StringReader(xml)))
        data class Ev(val type: Int, val name: String? = null, val text: String? = null, val attrs: Map<String, String> = emptyMap())
        val events = mutableListOf(Ev(XmlPullParser.START_DOCUMENT))
        fun walk(node: Node) {
            when (node.nodeType) {
                Node.ELEMENT_NODE -> {
                    val el = node as Element
                    val attrs = buildMap {
                        for (i in 0 until el.attributes.length) {
                            val a = el.attributes.item(i)
                            put(a.nodeName, a.nodeValue)
                        }
                    }
                    events.add(Ev(XmlPullParser.START_TAG, name = el.tagName, attrs = attrs))
                    for (i in 0 until el.childNodes.length) {
                        walk(el.childNodes.item(i))
                    }
                    events.add(Ev(XmlPullParser.END_TAG, name = el.tagName))
                }
                Node.TEXT_NODE -> {
                    events.add(Ev(XmlPullParser.TEXT, text = node.nodeValue))
                }
            }
        }
        walk(doc.documentElement)
        events.add(Ev(XmlPullParser.END_DOCUMENT))
        var idx = 0
        return java.lang.reflect.Proxy.newProxyInstance(
            XmlPullParser::class.java.classLoader,
            arrayOf(XmlPullParser::class.java)
        ) { _, method, args ->
            when (method.name) {
                "getEventType" -> events[idx].type
                "next" -> {
                    if (idx + 1 < events.size) idx++
                    events[idx].type
                }
                "getName" -> events[idx].name
                "getText" -> events[idx].text
                "getAttributeValue" -> events[idx].attrs[args[1] as String]
                else -> throw UnsupportedOperationException("Unexpected XmlPullParser call: ${method.name}")
            }
        } as XmlPullParser
    }

    @Test
    fun xmlConfig_parsesCrlDomainsWhenPresentAndEmptyWhenOmitted() {
        val withoutCrl = """
            <niap-security-config>
                <niap-rfc8603-strict-sigalg>true</niap-rfc8603-strict-sigalg>
            </niap-security-config>
        """.trimIndent()
        val h1 = NiapCertHelper.fromXmlParser(createDomPullParser(withoutCrl))
        assertTrue(h1.getCrlDomains().isEmpty())

        val withCrl = """
            <niap-security-config>
                <crl-domains>
                    <domain>localhost</domain>
                    <domain includeSubdomains="true">pki.corp.example</domain>
                    <domain includeSubdomains="false">crl.vendor.example</domain>
                </crl-domains>
            </niap-security-config>
        """.trimIndent()
        val h2 = NiapCertHelper.fromXmlParser(createDomPullParser(withCrl))
        assertEquals(
            listOf(
                CrlDomainRule("localhost", includeSubdomains = false),
                CrlDomainRule("pki.corp.example", includeSubdomains = true),
                CrlDomainRule("crl.vendor.example", includeSubdomains = false)
            ),
            h2.getCrlDomains()
        )
    }

    // -------------------------------------------------------------------------
    // CDP & CRLNumber DER parsing tests
    // -------------------------------------------------------------------------

    @Test
    fun extractHttpCrlUrls_extractsHttpAndSkipsLdap() {
        assertEquals(
            listOf("http://crl.example.test/inter.crl"),
            CrlValidator.extractHttpCrlUrls(loadCert("leaf.crt"))
        )
        // inter.crt has both ldap:// and http://; only http:// should be returned.
        assertEquals(
            listOf("http://crl.example.test/root.crl"),
            CrlValidator.extractHttpCrlUrls(loadCert("inter.crt"))
        )
        assertTrue(CrlValidator.extractHttpCrlUrls(loadCert("leaf-nocdp.crt")).isEmpty())
        assertTrue(CrlValidator.extractHttpCrlUrls(loadCert("leaf-ldaponly.crt")).isEmpty())
    }

    @Test
    fun extractCrlNumber_readsDerInteger() {
        val crl1 = CrlValidator.parseX509Crl(loadBytes("inter-good-n1.crl"), "http://crl.example.test/inter.crl")
        val crl2 = CrlValidator.parseX509Crl(loadBytes("inter-good-n2.crl"), "http://crl.example.test/inter.crl")
        assertEquals(BigInteger.ONE, CrlValidator.extractCrlNumber(crl1))
        assertEquals(BigInteger.TWO, CrlValidator.extractCrlNumber(crl2))
    }

    // -------------------------------------------------------------------------
    // CRL validation tests
    // -------------------------------------------------------------------------

    @Test
    fun verifyCertificate_goodCrlPasses() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val fetcher = CrlHttpFetcher { _, _, _ -> loadBytes("inter-good-n1.crl") }

        CrlValidator.verifyCertificate(
            cert = leaf,
            issuerCert = inter,
            crlDomains = allowedDomains,
            cache = CrlCache(),
            fetcher = fetcher,
            cleartextChecker = permitAllCleartext
        )
    }

    @Test
    fun verifyCertificate_revokedLeafFailsWithUrlAndReason() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val fetcher = CrlHttpFetcher { _, _, _ -> loadBytes("inter-leaf-revoked.crl") }

        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = allowedDomains,
                cache = CrlCache(),
                fetcher = fetcher,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected revoked leaf to fail")
        } catch (e: CertificateException) {
            val cpve = e.cause as CertPathValidatorException
            assertEquals(BasicReason.REVOKED, cpve.reason)
            assertTrue(e.message!!.contains("http://crl.example.test/inter.crl"))
            assertTrue(e.message!!.contains("KEY_COMPROMISE"))
        }
    }

    @Test
    fun verifyCertificate_revokedIntermediateFailsWithReason() {
        val inter = loadCert("inter.crt")
        val root = loadCert("root.crt")
        val fetcher = CrlHttpFetcher { _, _, _ -> loadBytes("root-inter-revoked.crl") }

        try {
            CrlValidator.verifyCertificate(
                cert = inter,
                issuerCert = root,
                crlDomains = allowedDomains,
                cache = CrlCache(),
                fetcher = fetcher,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected revoked intermediate to fail")
        } catch (e: CertificateException) {
            val cpve = e.cause as CertPathValidatorException
            assertEquals(BasicReason.REVOKED, cpve.reason)
            assertTrue(e.message!!.contains("http://crl.example.test/root.crl"))
            assertTrue(e.message!!.contains("CA_COMPROMISE"))
        }
    }

    @Test
    fun verifyCertificate_expiredCrlFails() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val fetcher = CrlHttpFetcher { _, _, _ -> loadBytes("inter-expired.crl") }

        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = allowedDomains,
                cache = CrlCache(),
                fetcher = fetcher,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected expired CRL to fail")
        } catch (e: CertificateException) {
            val cpve = e.cause as CertPathValidatorException
            assertEquals(BasicReason.EXPIRED, cpve.reason)
        }
    }

    @Test
    fun verifyCertificate_notYetValidCrlFails() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val crlBytes = loadBytes("inter-good-n1.crl")
        val parsed = CrlValidator.parseX509Crl(crlBytes, "http://crl.example.test/inter.crl")
        val tooEarlyMs = parsed.thisUpdate.time - CrlValidator.THIS_UPDATE_CLOCK_SKEW_MS - 60_000L

        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = allowedDomains,
                nowMs = tooEarlyMs,
                cache = CrlCache(),
                fetcher = CrlHttpFetcher { _, _, _ -> crlBytes },
                cleartextChecker = permitAllCleartext
            )
            fail("Expected not-yet-valid CRL to fail")
        } catch (e: CertificateException) {
            val cpve = e.cause as CertPathValidatorException
            assertEquals(BasicReason.NOT_YET_VALID, cpve.reason)
        }
    }

    @Test
    fun verifyCertificate_sha256CrlFailsAlgorithmPolicy() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val fetcher = CrlHttpFetcher { _, _, _ -> loadBytes("inter-sha256.crl") }

        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = allowedDomains,
                cache = CrlCache(),
                fetcher = fetcher,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected SHA-256 CRL to fail")
        } catch (e: CertificateException) {
            val cpve = e.cause as CertPathValidatorException
            assertEquals(BasicReason.ALGORITHM_CONSTRAINED, cpve.reason)
        }
    }

    @Test
    fun verifyCertificate_corruptSignatureFails() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val fetcher = CrlHttpFetcher { _, _, _ -> loadBytes("inter-corrupt.crl") }

        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = allowedDomains,
                cache = CrlCache(),
                fetcher = fetcher,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected corrupt CRL signature to fail")
        } catch (e: CertificateException) {
            val cpve = e.cause as CertPathValidatorException
            assertEquals(BasicReason.INVALID_SIGNATURE, cpve.reason)
        }
    }

    @Test
    fun verifyCertificate_issuerWithoutCrlSignFails() {
        val leafNoCrl = loadCert("leaf-nocrl.crt")
        val interNoCrl = loadCert("inter-nocrl.crt")
        val fetcher = CrlHttpFetcher { _, _, _ -> loadBytes("inter-nocrl.crl") }

        try {
            CrlValidator.verifyCertificate(
                cert = leafNoCrl,
                issuerCert = interNoCrl,
                crlDomains = allowedDomains,
                cache = CrlCache(),
                fetcher = fetcher,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected issuer without cRLSign to fail")
        } catch (e: CertificateException) {
            val cpve = e.cause as CertPathValidatorException
            assertEquals(BasicReason.INVALID_SIGNATURE, cpve.reason)
            assertTrue(e.message!!.contains("cRLSign"))
        }
    }

    @Test
    fun verifyCertificate_unsupportedCriticalExtensionFails() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val fetcher = CrlHttpFetcher { _, _, _ -> loadBytes("inter-delta.crl") }

        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = allowedDomains,
                cache = CrlCache(),
                fetcher = fetcher,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected delta CRL critical extension to fail")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("2.5.29.27"))
        }
    }

    @Test
    fun verifyCertificate_wrongIssuerDnFails() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        // Serve root's CRL instead of intermediate's CRL.
        val fetcher = CrlHttpFetcher { _, _, _ -> loadBytes("root-good.crl") }

        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = allowedDomains,
                cache = CrlCache(),
                fetcher = fetcher,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected CRL issuer mismatch to fail")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("does not match certificate issuer"))
        }
    }

    @Test
    fun verifyCertificate_undeclaredHostAndBlockedCleartextFailWithClearMessages() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val neverCalled = CrlHttpFetcher { _, _, _ -> throw AssertionError("Fetcher must not be called") }

        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = listOf(CrlDomainRule.parse("other.example.test")),
                cache = CrlCache(),
                fetcher = neverCalled,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected undeclared host to fail")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("not declared in <crl-domains>"))
        }

        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = allowedDomains,
                cache = CrlCache(),
                fetcher = neverCalled,
                cleartextChecker = CleartextPolicyChecker { false }
            )
            fail("Expected cleartext block to fail")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("network_security_config.xml"))
        }
    }

    @Test
    fun verifyCertificate_missingOrLdapOnlyCdpFailsClosed() {
        val inter = loadCert("inter.crt")
        val neverCalled = CrlHttpFetcher { _, _, _ -> throw AssertionError("Fetcher must not be called") }

        for (fixture in listOf("leaf-nocdp.crt", "leaf-ldaponly.crt")) {
            try {
                CrlValidator.verifyCertificate(
                    cert = loadCert(fixture),
                    issuerCert = inter,
                    crlDomains = allowedDomains,
                    cache = CrlCache(),
                    fetcher = neverCalled,
                    cleartextChecker = permitAllCleartext
                )
                fail("Expected $fixture to fail closed")
            } catch (e: CertificateException) {
                assertTrue(e.message!!.contains("no usable http:// CRL distribution point URI"))
            }
        }
    }

    // -------------------------------------------------------------------------
    // Caching, anti-rollback, and concurrent fetch deduplication tests
    // -------------------------------------------------------------------------

    @Test
    fun crlCache_cachesUntilNextUpdateAndPreventsRollback() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val cache = CrlCache()
        val fetchCount = AtomicInteger(0)
        val crlN2Bytes = loadBytes("inter-good-n2.crl")
        val crlN1Bytes = loadBytes("inter-good-n1.crl")
        val crlN2 = CrlValidator.parseX509Crl(crlN2Bytes, "http://crl.example.test/inter.crl")

        var payload = crlN2Bytes
        val fetcher = CrlHttpFetcher { _, _, _ ->
            fetchCount.incrementAndGet()
            payload
        }

        // First call fetches CRL #2 and caches it.
        CrlValidator.verifyCertificate(leaf, inter, allowedDomains, cache = cache, fetcher = fetcher, cleartextChecker = permitAllCleartext)
        // Second call hits cache (no second fetch).
        CrlValidator.verifyCertificate(leaf, inter, allowedDomains, cache = cache, fetcher = fetcher, cleartextChecker = permitAllCleartext)
        assertEquals(1, fetchCount.get())

        // Simulate cache expiry (advance past CRL #2's nextUpdate) — actually put CRL #2 with a short
        // synthetic nextUpdate so CRL #1 is still valid at checkTimeMs, triggering anti-rollback!
        val checkTimeMs = System.currentTimeMillis()
        cache.clear()
        cache.putIfNotOlder(
            url = "http://crl.example.test/inter.crl",
            candidate = CrlCache.CachedCrl(
                crl = crlN2,
                crlNumber = BigInteger.TWO,
                thisUpdateMs = crlN2.thisUpdate.time,
                nextUpdateMs = checkTimeMs - 1_000L // expired so refresh is attempted
            )
        )

        payload = crlN1Bytes
        try {
            CrlValidator.verifyCertificate(
                cert = leaf,
                issuerCert = inter,
                crlDomains = allowedDomains,
                nowMs = checkTimeMs,
                cache = cache,
                fetcher = fetcher,
                cleartextChecker = permitAllCleartext
            )
            fail("Expected rollback from CRL #2 to CRL #1 to be rejected")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("CRL rollback detected"))
        }
        // Cache must still hold CRL #2, not CRL #1.
        assertEquals(BigInteger.TWO, cache.get("http://crl.example.test/inter.crl")?.crlNumber)
    }

    @Test
    fun crlCache_deduplicatesConcurrentFetches() {
        val leaf = loadCert("leaf.crt")
        val inter = loadCert("inter.crt")
        val cache = CrlCache()
        val fetchCount = AtomicInteger(0)
        val enteredFetch = CountDownLatch(1)
        val releaseFetch = CountDownLatch(1)
        val crlBytes = loadBytes("inter-good-n1.crl")

        val slowFetcher = CrlHttpFetcher { _, _, _ ->
            fetchCount.incrementAndGet()
            enteredFetch.countDown()
            releaseFetch.await(5, TimeUnit.SECONDS)
            crlBytes
        }

        val pool = Executors.newFixedThreadPool(2)
        try {
            val f1 = pool.submit {
                CrlValidator.verifyCertificate(leaf, inter, allowedDomains, cache = cache, fetcher = slowFetcher, cleartextChecker = permitAllCleartext)
            }
            assertTrue(enteredFetch.await(5, TimeUnit.SECONDS))
            val f2 = pool.submit {
                CrlValidator.verifyCertificate(leaf, inter, allowedDomains, cache = cache, fetcher = slowFetcher, cleartextChecker = permitAllCleartext)
            }
            Thread.sleep(100)
            releaseFetch.countDown()
            f1.get(5, TimeUnit.SECONDS)
            f2.get(5, TimeUnit.SECONDS)
            assertEquals(1, fetchCount.get())
        } finally {
            pool.shutdownNow()
        }
    }

    // -------------------------------------------------------------------------
    // NiapX509TrustManager precedence tests (OCSP staple vs CRL)
    // -------------------------------------------------------------------------

    private class StubTrustManager(private val anchors: Array<X509Certificate>) : X509ExtendedTrustManager() {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: java.net.Socket?) = Unit
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: javax.net.ssl.SSLEngine?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: java.net.Socket?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: javax.net.ssl.SSLEngine?) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = anchors
    }

    private class StubExtendedSession(private val staples: List<ByteArray>) : ExtendedSSLSession() {
        @Suppress("unused")
        fun getStatusResponses(): MutableList<ByteArray> = staples.toMutableList()
        override fun getLocalSupportedSignatureAlgorithms(): Array<String> = emptyArray()
        override fun getPeerSupportedSignatureAlgorithms(): Array<String> = emptyArray()
        override fun getId(): ByteArray = ByteArray(0)
        override fun getSessionContext(): SSLSessionContext? = null
        override fun getCreationTime(): Long = 0L
        override fun getLastAccessedTime(): Long = 0L
        override fun invalidate() = Unit
        override fun isValid(): Boolean = true
        override fun putValue(name: String?, value: Any?) = Unit
        override fun getValue(name: String?): Any? = null
        override fun removeValue(name: String?) = Unit
        override fun getValueNames(): Array<String> = emptyArray()
        override fun getPeerCertificates(): Array<Certificate> = emptyArray()
        override fun getLocalCertificates(): Array<Certificate>? = null
        @Suppress("OVERRIDE_DEPRECATION")
        override fun getPeerCertificateChain(): Array<javax.security.cert.X509Certificate> = emptyArray()
        override fun getPeerPrincipal(): Principal = Principal { "CN=localhost" }
        override fun getLocalPrincipal(): Principal? = null
        override fun getCipherSuite(): String = "TLS_AES_256_GCM_SHA384"
        override fun getProtocol(): String = "TLSv1.3"
        override fun getPeerHost(): String = "localhost"
        override fun getPeerPort(): Int = 9443
        override fun getPacketBufferSize(): Int = 16384
        override fun getApplicationBufferSize(): Int = 16384
    }

    private class StubSSLSocket(private val hsSession: SSLSession) : SSLSocket() {
        override fun getHandshakeSession(): SSLSession = hsSession
        override fun getSupportedCipherSuites(): Array<String> = emptyArray()
        override fun getEnabledCipherSuites(): Array<String> = emptyArray()
        override fun setEnabledCipherSuites(suites: Array<out String>?) = Unit
        override fun getSupportedProtocols(): Array<String> = emptyArray()
        override fun getEnabledProtocols(): Array<String> = emptyArray()
        override fun setEnabledProtocols(protocols: Array<out String>?) = Unit
        override fun getSession(): SSLSession = hsSession
        override fun addHandshakeCompletedListener(listener: javax.net.ssl.HandshakeCompletedListener?) = Unit
        override fun removeHandshakeCompletedListener(listener: javax.net.ssl.HandshakeCompletedListener?) = Unit
        override fun startHandshake() = Unit
        override fun setUseClientMode(mode: Boolean) = Unit
        override fun getUseClientMode(): Boolean = true
        override fun setNeedClientAuth(need: Boolean) = Unit
        override fun getNeedClientAuth(): Boolean = false
        override fun setWantClientAuth(want: Boolean) = Unit
        override fun getWantClientAuth(): Boolean = false
        override fun setEnableSessionCreation(flag: Boolean) = Unit
        override fun getEnableSessionCreation(): Boolean = true
    }

    @Test
    fun trustManager_crlDisabled_noStapleKeepsExactR7Error() {
        NiapTlsPolicy.overridePublicStapleApiAvailable = true
        val root = loadCert("root.crt")
        val inter = loadCert("inter.crt")
        val leaf = loadCert("leaf.crt")
        val tm = NiapX509TrustManager(StubTrustManager(arrayOf(root)), NiapCertValidator())

        try {
            tm.checkServerTrusted(arrayOf(leaf, inter), "ECDHE_ECDSA", StubSSLSocket(StubExtendedSession(emptyList())))
            fail("Expected missing staple to fail when CRL is disabled")
        } catch (e: CertificateException) {
            assertEquals(
                "Revocation status unavailable: server did not staple an OCSP response (OCSP stapling is required)",
                e.message
            )
        }
    }

    @Test
    fun trustManager_crlEnabled_noStapleUsesLeafAndIntermediateCrls() {
        NiapTlsPolicy.overridePublicStapleApiAvailable = true
        val root = loadCert("root.crt")
        val inter = loadCert("inter.crt")
        val leaf = loadCert("leaf.crt")
        val fetched = mutableListOf<String>()
        val fetcher = CrlHttpFetcher { url, _, _ ->
            fetched.add(url)
            when (url) {
                "http://crl.example.test/inter.crl" -> loadBytes("inter-good-n1.crl")
                "http://crl.example.test/root.crl" -> loadBytes("root-good.crl")
                else -> throw IOException("Unexpected URL $url")
            }
        }
        val tm = NiapX509TrustManager(
            delegate = StubTrustManager(arrayOf(root)),
            validator = NiapCertValidator(),
            crlDomains = allowedDomains,
            crlCache = CrlCache(),
            crlFetcher = fetcher,
            cleartextChecker = permitAllCleartext,
            clockMs = { System.currentTimeMillis() }
        )

        tm.checkServerTrusted(arrayOf(leaf, inter), "ECDHE_ECDSA", StubSSLSocket(StubExtendedSession(emptyList())))
        assertEquals(
            listOf("http://crl.example.test/inter.crl", "http://crl.example.test/root.crl"),
            fetched
        )
    }

    @Test
    fun trustManager_crlEnabled_goodStapleSkipsLeafCrlButChecksIntermediateCrl() {
        NiapTlsPolicy.overridePublicStapleApiAvailable = true
        val root = loadCert("root.crt")
        val inter = loadCert("inter.crt")
        val leaf = loadCert("leaf.crt")
        val fetched = mutableListOf<String>()
        val fetcher = CrlHttpFetcher { url, _, _ ->
            fetched.add(url)
            when (url) {
                "http://crl.example.test/root.crl" -> loadBytes("root-good.crl")
                else -> throw AssertionError("Should not fetch $url when leaf staple is present")
            }
        }
        val tm = NiapX509TrustManager(
            delegate = StubTrustManager(arrayOf(root)),
            validator = NiapCertValidator(),
            crlDomains = allowedDomains,
            crlCache = CrlCache(),
            crlFetcher = fetcher,
            cleartextChecker = permitAllCleartext,
            clockMs = { System.currentTimeMillis() }
        )

        tm.checkServerTrusted(
            arrayOf(leaf, inter),
            "ECDHE_ECDSA",
            StubSSLSocket(StubExtendedSession(listOf(loadBytes("leaf-ocsp-good.der"))))
        )
        assertEquals(listOf("http://crl.example.test/root.crl"), fetched)
    }

    @Test
    fun trustManager_crlEnabled_invalidStapleDoesNotFallBackToCrl() {
        NiapTlsPolicy.overridePublicStapleApiAvailable = true
        val root = loadCert("root.crt")
        val inter = loadCert("inter.crt")
        val leaf = loadCert("leaf.crt")
        val neverCalled = CrlHttpFetcher { url, _, _ ->
            throw AssertionError("Must not fall back to CRL ($url) on invalid staple")
        }
        val tm = NiapX509TrustManager(
            delegate = StubTrustManager(arrayOf(root)),
            validator = NiapCertValidator(),
            crlDomains = allowedDomains,
            crlCache = CrlCache(),
            crlFetcher = neverCalled,
            cleartextChecker = permitAllCleartext,
            clockMs = { System.currentTimeMillis() }
        )

        try {
            tm.checkServerTrusted(
                arrayOf(leaf, inter),
                "ECDHE_ECDSA",
                StubSSLSocket(StubExtendedSession(listOf(loadBytes("leaf-ocsp-revoked.der"))))
            )
            fail("Expected revoked OCSP staple to fail without falling back to CRL")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("Stapled OCSP verification failed"))
        }
    }

    @Test
    fun trustManager_crlEnabled_goodStapleWithRevokedIntermediateFails() {
        NiapTlsPolicy.overridePublicStapleApiAvailable = true
        val root = loadCert("root.crt")
        val inter = loadCert("inter.crt")
        val leaf = loadCert("leaf.crt")
        val fetcher = CrlHttpFetcher { url, _, _ ->
            when (url) {
                "http://crl.example.test/root.crl" -> loadBytes("root-inter-revoked.crl")
                else -> throw IOException("Unexpected URL $url")
            }
        }
        val tm = NiapX509TrustManager(
            delegate = StubTrustManager(arrayOf(root)),
            validator = NiapCertValidator(),
            crlDomains = allowedDomains,
            crlCache = CrlCache(),
            crlFetcher = fetcher,
            cleartextChecker = permitAllCleartext,
            clockMs = { System.currentTimeMillis() }
        )

        try {
            tm.checkServerTrusted(
                arrayOf(leaf, inter),
                "ECDHE_ECDSA",
                StubSSLSocket(StubExtendedSession(listOf(loadBytes("leaf-ocsp-good.der"))))
            )
            fail("Expected revoked intermediate to fail even with good leaf OCSP staple")
        } catch (e: CertificateException) {
            val cpve = e.cause as CertPathValidatorException
            assertEquals(BasicReason.REVOKED, cpve.reason)
            assertTrue(e.message!!.contains("CA_COMPROMISE"))
        }
    }
}
