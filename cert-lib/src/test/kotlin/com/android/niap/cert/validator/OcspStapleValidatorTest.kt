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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.Principal
import java.security.cert.CertPathValidatorException
import java.security.cert.Certificate
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSessionContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager
import java.nio.ByteBuffer

class OcspStapleValidatorTest {

    private fun loadResource(name: String): ByteArray {
        val stream = javaClass.classLoader!!.getResourceAsStream("ocsp/$name")
            ?: throw IllegalStateException("Missing test fixture: ocsp/$name")
        return stream.use { it.readBytes() }
    }

    private fun loadCert(name: String): X509Certificate {
        val cf = CertificateFactory.getInstance("X.509")
        return cf.generateCertificate(loadResource(name).inputStream()) as X509Certificate
    }

    private val caCert by lazy { loadCert("ca.crt") }
    private val leafCert by lazy { loadCert("server.crt") }

    private fun fakeTrustManager(anchors: Array<X509Certificate> = arrayOf(caCert)): X509TrustManager =
        object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = anchors
        }

    class FakeExtendedSession(private val responses: List<ByteArray>) : ExtendedSSLSession() {
        override fun getLocalSupportedSignatureAlgorithms(): Array<String> = emptyArray()
        override fun getPeerSupportedSignatureAlgorithms(): Array<String> = emptyArray()
        fun getStatusResponses(): List<ByteArray> = responses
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
        @Deprecated("Deprecated in Java")
        override fun getPeerCertificateChain(): Array<javax.security.cert.X509Certificate> = emptyArray()
        override fun getPeerPrincipal(): Principal? = null
        override fun getLocalPrincipal(): Principal? = null
        override fun getCipherSuite(): String = "TLS_AES_256_GCM_SHA384"
        override fun getProtocol(): String = "TLSv1.3"
        override fun getPeerHost(): String = "localhost"
        override fun getPeerPort(): Int = 443
        override fun getPacketBufferSize(): Int = 16384
        override fun getApplicationBufferSize(): Int = 16384
    }

    private fun fakeExtendedSession(responses: List<ByteArray>): ExtendedSSLSession =
        FakeExtendedSession(responses)

    private fun fakeSslSocket(handshakeSession: SSLSession?): SSLSocket =
        object : SSLSocket() {
            override fun getHandshakeSession(): SSLSession? = handshakeSession
            override fun getSupportedCipherSuites(): Array<String> = emptyArray()
            override fun getEnabledCipherSuites(): Array<String> = emptyArray()
            override fun setEnabledCipherSuites(suites: Array<out String>?) = Unit
            override fun getSupportedProtocols(): Array<String> = emptyArray()
            override fun getEnabledProtocols(): Array<String> = emptyArray()
            override fun setEnabledProtocols(protocols: Array<out String>?) = Unit
            override fun getSession(): SSLSession? = handshakeSession
            override fun addHandshakeCompletedListener(listener: HandshakeCompletedListener?) = Unit
            override fun removeHandshakeCompletedListener(listener: HandshakeCompletedListener?) = Unit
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

    private fun fakeSslEngine(handshakeSession: SSLSession?): SSLEngine =
        object : SSLEngine() {
            override fun getHandshakeSession(): SSLSession? = handshakeSession
            override fun wrap(srcs: Array<out ByteBuffer>?, offset: Int, length: Int, dst: ByteBuffer?): SSLEngineResult =
                throw UnsupportedOperationException()
            override fun unwrap(src: ByteBuffer?, dsts: Array<out ByteBuffer>?, offset: Int, length: Int): SSLEngineResult =
                throw UnsupportedOperationException()
            override fun getDelegatedTask(): Runnable? = null
            override fun closeInbound() = Unit
            override fun isInboundDone(): Boolean = false
            override fun closeOutbound() = Unit
            override fun isOutboundDone(): Boolean = false
            override fun getSupportedCipherSuites(): Array<String> = emptyArray()
            override fun getEnabledCipherSuites(): Array<String> = emptyArray()
            override fun setEnabledCipherSuites(suites: Array<out String>?) = Unit
            override fun getSupportedProtocols(): Array<String> = emptyArray()
            override fun getEnabledProtocols(): Array<String> = emptyArray()
            override fun setEnabledProtocols(protocols: Array<out String>?) = Unit
            override fun getSession(): SSLSession? = handshakeSession
            override fun beginHandshake() = Unit
            override fun getHandshakeStatus(): SSLEngineResult.HandshakeStatus = SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING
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
    fun goodStaple_isAcceptedViaSocketAndEngine() {
        val good = loadResource("good.der")
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())
        val session = fakeExtendedSession(listOf(good))

        // Full chain [leaf, ca] via socket
        tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(session))
        // Leaf-only chain [leaf] (root resolved from acceptedIssuers) via engine
        tm.checkServerTrusted(arrayOf(leafCert), "ECDHE_ECDSA", fakeSslEngine(session))
    }

    @Test
    fun goodStapleWithoutEmbeddedCerts_isAcceptedUsingIssuerKey() {
        val goodNoCerts = loadResource("good-nocerts.der")
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())
        val session = fakeExtendedSession(listOf(goodNoCerts))

        tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(session))
    }

    @Test
    fun missingStaple_isRejectedWithClearMessage() {
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())
        val emptySession = fakeExtendedSession(emptyList())

        try {
            tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(emptySession))
            fail("Expected CertificateException when no OCSP staple is present")
        } catch (e: CertificateException) {
            assertEquals(
                "Revocation status unavailable: server did not staple an OCSP response (OCSP stapling is required)",
                e.message
            )
        }
    }

    @Test
    fun revokedStaple_isRejectedWithRevokedReason() {
        val revoked = loadResource("revoked.der")
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())
        val session = fakeExtendedSession(listOf(revoked))

        try {
            tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(session))
            fail("Expected CertificateException for revoked OCSP staple")
        } catch (e: CertificateException) {
            val cause = e.cause
            assertTrue("Expected CertPathValidatorException cause, got $cause", cause is CertPathValidatorException)
            assertEquals(
                CertPathValidatorException.BasicReason.REVOKED,
                (cause as CertPathValidatorException).reason
            )
        }
    }

    @Test
    fun badSignerStaple_isRejectedWithCertPathValidatorExceptionCause() {
        val badSigner = loadResource("badsigner.der")
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())
        val session = fakeExtendedSession(listOf(badSigner))

        try {
            tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(session))
            fail("Expected CertificateException for unauthorized OCSP signer")
        } catch (e: CertificateException) {
            assertTrue(
                "Expected CertPathValidatorException cause, got ${e.cause}",
                e.cause is CertPathValidatorException
            )
        }
    }

    @Test
    fun corruptStaple_isRejectedWithCertPathValidatorExceptionCause() {
        val corrupt = loadResource("corrupt.der")
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())
        val session = fakeExtendedSession(listOf(corrupt))

        try {
            tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(session))
            fail("Expected CertificateException for corrupt OCSP staple")
        } catch (e: CertificateException) {
            assertTrue(
                "Expected CertPathValidatorException cause, got ${e.cause}",
                e.cause is CertPathValidatorException
            )
        }
    }

    @Test
    fun sha256SignedStaple_isRejectedByFiaX509AlgorithmConstraints() {
        val sha256 = loadResource("good-sha256.der")
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())
        val session = fakeExtendedSession(listOf(sha256))

        try {
            tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(session))
            fail("Expected CertificateException for SHA-256 signed OCSP staple")
        } catch (e: CertificateException) {
            val cause = e.cause
            assertTrue("Expected CertPathValidatorException cause, got $cause", cause is CertPathValidatorException)
            assertEquals(
                CertPathValidatorException.BasicReason.ALGORITHM_CONSTRAINED,
                (cause as CertPathValidatorException).reason
            )
            assertTrue(
                "Expected OID 1.2.840.10045.4.3.2 in message: ${cause.message}",
                cause.message!!.contains("1.2.840.10045.4.3.2")
            )
        }
    }

    class FakeNonExtendedSession(private val responses: List<ByteArray>) : SSLSession {
        @Suppress("unused")
        fun getStatusResponses(): List<ByteArray> = responses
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
        @Deprecated("Deprecated in Java")
        override fun getPeerCertificateChain(): Array<javax.security.cert.X509Certificate> = emptyArray()
        override fun getPeerPrincipal(): Principal? = null
        override fun getLocalPrincipal(): Principal? = null
        override fun getCipherSuite(): String = "TLS_AES_256_GCM_SHA384"
        override fun getProtocol(): String = "TLSv1.3"
        override fun getPeerHost(): String = "localhost"
        override fun getPeerPort(): Int = 443
        override fun getPacketBufferSize(): Int = 16384
        override fun getApplicationBufferSize(): Int = 16384
    }

    class ThrowingExtendedSession(private val error: Throwable) : ExtendedSSLSession() {
        override fun getLocalSupportedSignatureAlgorithms(): Array<String> = emptyArray()
        override fun getPeerSupportedSignatureAlgorithms(): Array<String> = emptyArray()
        fun getStatusResponses(): List<ByteArray> = throw error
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
        @Deprecated("Deprecated in Java")
        override fun getPeerCertificateChain(): Array<javax.security.cert.X509Certificate> = emptyArray()
        override fun getPeerPrincipal(): Principal? = null
        override fun getLocalPrincipal(): Principal? = null
        override fun getCipherSuite(): String = "TLS_AES_256_GCM_SHA384"
        override fun getProtocol(): String = "TLSv1.3"
        override fun getPeerHost(): String = "localhost"
        override fun getPeerPort(): Int = 443
        override fun getPacketBufferSize(): Int = 16384
        override fun getApplicationBufferSize(): Int = 16384
    }

    @Test
    fun nonExtendedSessionWithConcreteMethod_isNotReflectedAndFailsWithApiUnavailable() {
        val good = loadResource("good.der")
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())
        val concreteOnlySession = FakeNonExtendedSession(listOf(good))

        try {
            tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(concreteOnlySession))
            fail("Expected CertificateException when session is not an ExtendedSSLSession")
        } catch (e: CertificateException) {
            assertTrue(
                "Expected platform API unavailable message, got: ${e.message}",
                e.message!!.contains("platform API unavailable")
            )
            assertTrue(
                "Must not report misleading 'server did not staple' message: ${e.message}",
                !e.message!!.contains("server did not staple")
            )
        }
    }

    @Test
    fun extendedSessionThrowingError_failsWithApiUnavailableAndPreservesCause() {
        val rootCause = UnsupportedOperationException("statusResponses not supported")
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())
        val session = ThrowingExtendedSession(rootCause)

        try {
            tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(session))
            fail("Expected CertificateException when getStatusResponses() throws")
        } catch (e: CertificateException) {
            assertTrue(
                "Expected platform API unavailable message, got: ${e.message}",
                e.message!!.contains("platform API unavailable")
            )
            assertEquals(rootCause, e.cause)
        }
    }

    @Test
    fun nullHandshakeSession_failsWithApiUnavailable() {
        val tm = NiapX509TrustManager(fakeTrustManager(), NiapCertValidator())

        try {
            tm.checkServerTrusted(arrayOf(leafCert, caCert), "ECDHE_ECDSA", fakeSslSocket(null))
            fail("Expected CertificateException when handshakeSession is null")
        } catch (e: CertificateException) {
            assertTrue(
                "Expected platform API unavailable message, got: ${e.message}",
                e.message!!.contains("platform API unavailable")
            )
        }
    }
}
