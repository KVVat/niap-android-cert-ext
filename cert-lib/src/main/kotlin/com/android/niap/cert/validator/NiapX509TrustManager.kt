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

package com.android.niap.cert.validator

import android.util.Log
import java.lang.reflect.InvocationTargetException
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/**
 * Session-aware [X509ExtendedTrustManager] that delegates chain building/verification to [delegate],
 * applies [NiapCertValidator] checks, and enforces hard-fail revocation verification
 * (FIA_X509_EXT.1.1) on server handshakes:
 *
 * - By default (when [crlDomains] is empty), enforces offline stapled OCSP on the leaf
 *   certificate only (RFC 6066).
 * - When [crlDomains] is non-empty (opt-in CRL checking), stapled OCSP is still preferred for
 *   the leaf certificate (an invalid staple fails without falling back to CRL); if the server
 *   omits a staple, the leaf is checked via its HTTP CRL distribution point. Non-trust-anchor
 *   intermediate CAs are always checked via their HTTP CRL distribution points. The trust
 *   anchor is not checked.
 *
 * Note on TLS session resumption: resumed TLS sessions do not re-invoke [checkServerTrusted],
 * so certificate and revocation checks run only on full handshakes.
 */
class NiapX509TrustManager internal constructor(
    private val delegate: X509TrustManager,
    private val validator: NiapCertValidator,
    private val crlDomains: List<CrlDomainRule>,
    private val crlCache: CrlCache,
    private val crlFetcher: CrlHttpFetcher,
    private val cleartextChecker: CleartextPolicyChecker,
    private val clockMs: () -> Long
) : X509ExtendedTrustManager() {

    @JvmOverloads
    constructor(
        delegate: X509TrustManager,
        validator: NiapCertValidator = NiapCertValidator(),
        crlDomains: List<CrlDomainRule> = emptyList()
    ) : this(
        delegate = delegate,
        validator = validator,
        crlDomains = crlDomains.toList(),
        crlCache = CrlValidator.defaultCache,
        crlFetcher = CrlValidator.defaultFetcher,
        cleartextChecker = CrlValidator.defaultCleartextChecker,
        clockMs = { System.currentTimeMillis() }
    )

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        delegate.checkClientTrusted(chain, authType)
    }

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?
    ) {
        if (delegate is X509ExtendedTrustManager) {
            delegate.checkClientTrusted(chain, authType, socket)
        } else {
            delegate.checkClientTrusted(chain, authType)
        }
    }

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?
    ) {
        if (delegate is X509ExtendedTrustManager) {
            delegate.checkClientTrusted(chain, authType, engine)
        } else {
            delegate.checkClientTrusted(chain, authType)
        }
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        delegate.checkServerTrusted(chain, authType)
        if (chain != null) {
            validator.validateCertificate(chain)
            if (crlDomains.isNotEmpty()) {
                verifyRevocationWithCrl(chain, session = null, sslSocket = null)
                return
            }
        }
        throw CertificateException(
            "Revocation status unavailable: no TLS session available to verify the stapled OCSP response " +
                "(use a session-aware X509ExtendedTrustManager call)"
        )
    }

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?
    ) {
        if (delegate is X509ExtendedTrustManager) {
            delegate.checkServerTrusted(chain, authType, socket)
        } else {
            delegate.checkServerTrusted(chain, authType)
        }
        if (chain != null) {
            validator.validateCertificate(chain)
            val sslSocket = socket as? SSLSocket
            verifyRevocation(chain, sslSocket?.handshakeSession, sslSocket)
        }
    }

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?
    ) {
        if (delegate is X509ExtendedTrustManager) {
            delegate.checkServerTrusted(chain, authType, engine)
        } else {
            delegate.checkServerTrusted(chain, authType)
        }
        if (chain != null) {
            validator.validateCertificate(chain)
            verifyRevocation(chain, engine?.handshakeSession, sslSocket = null)
        }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> {
        return delegate.acceptedIssuers
    }

    private fun verifyRevocation(
        chain: Array<out X509Certificate>,
        session: SSLSession?,
        sslSocket: SSLSocket?
    ) {
        if (crlDomains.isEmpty()) {
            verifyStapledOcsp(chain, session, sslSocket)
        } else {
            verifyRevocationWithCrl(chain, session, sslSocket)
        }
    }

    private fun verifyRevocationWithCrl(
        chain: Array<out X509Certificate>,
        session: SSLSession?,
        sslSocket: SSLSocket?
    ) {
        val resolved = RevocationPolicy.resolvePathAndAnchor(
            chain = chain,
            acceptedIssuers = delegate.acceptedIssuers,
            contextLabel = "revocation verification"
        )
        val nowMs = clockMs()

        // 1. Leaf certificate: prefer stapled OCSP when present; fall back to CRL only when absent.
        val leafStaple = readOptionalLeafStaple(session, sslSocket)
        if (leafStaple != null) {
            OcspStapleValidator.verify(
                chain = chain,
                stapledResponse = leafStaple,
                acceptedIssuers = delegate.acceptedIssuers
            )
        } else {
            CrlValidator.verifyCertificate(
                cert = resolved.pathCerts[0],
                issuerCert = resolved.issuerFor(0),
                crlDomains = crlDomains,
                missingCdpPrefix = "Revocation status unavailable: server did not staple an OCSP response and",
                certIndex = 0,
                nowMs = nowMs,
                cache = crlCache,
                fetcher = crlFetcher,
                cleartextChecker = cleartextChecker
            )
        }

        // 2. Intermediate CAs (all non-trust-anchor CA certificates): always check via CRL.
        for (i in 1 until resolved.pathCerts.size) {
            CrlValidator.verifyCertificate(
                cert = resolved.pathCerts[i],
                issuerCert = resolved.issuerFor(i),
                crlDomains = crlDomains,
                missingCdpPrefix = "Revocation status unavailable: intermediate CA",
                certIndex = i,
                nowMs = nowMs,
                cache = crlCache,
                fetcher = crlFetcher,
                cleartextChecker = cleartextChecker
            )
        }
    }

    /**
     * Reads the leaf stapled OCSP response when available, returning null only when the server
     * did not staple a response (or no session is available). Platform API errors are never
     * swallowed and fail closed.
     */
    private fun readOptionalLeafStaple(
        session: SSLSession?,
        sslSocket: SSLSocket?
    ): ByteArray? {
        if (NiapTlsPolicy.isPublicStapleApiAvailable) {
            if (session == null) return null
            runCatching {
                Log.i(TAG, "OCSP staple source: public API (ExtendedSSLSession.getStatusResponses)")
            }
            val responses = when (val result = readStatusResponses(session)) {
                is StapleReadResult.Available -> result.responses
                is StapleReadResult.Unavailable -> throw CertificateException(result.reason, result.cause)
            }
            return responses.firstOrNull { it.isNotEmpty() }
        } else {
            if (sslSocket == null) return null
            val forcedNote = if (NiapTlsPolicy.isForceTls12WireCaptureEnabled) " [forced test mode]" else ""
            runCatching {
                Log.i(TAG, "OCSP staple source: TLS 1.2 wire capture (CertificateStatus)$forcedNote")
            }
            val capture = WireOcspRegistry.lookup(sslSocket) ?: return null
            if (capture.negotiatedTls13 || session?.protocol.equals("TLSv1.3", ignoreCase = true)) {
                throw CertificateException(
                    "Revocation status unavailable: stapled OCSP responses are not accessible on this platform version " +
                        "for TLSv1.3 connections"
                )
            }
            return capture.ocspResponse?.takeIf { it.isNotEmpty() }
        }
    }

    private fun verifyStapledOcsp(
        chain: Array<out X509Certificate>,
        session: SSLSession?,
        sslSocket: SSLSocket?
    ) {
        val leafStaple = if (NiapTlsPolicy.isPublicStapleApiAvailable) {
            runCatching {
                Log.i(TAG, "OCSP staple source: public API (ExtendedSSLSession.getStatusResponses)")
            }
            val responses = when (val result = readStatusResponses(session)) {
                is StapleReadResult.Available -> result.responses
                is StapleReadResult.Unavailable -> throw CertificateException(result.reason, result.cause)
            }
            responses.firstOrNull { it.isNotEmpty() }
                ?: throw CertificateException(
                    "Revocation status unavailable: server did not staple an OCSP response (OCSP stapling is required)"
                )
        } else {
            val forcedNote = if (NiapTlsPolicy.isForceTls12WireCaptureEnabled) " [forced test mode]" else ""
            runCatching {
                Log.i(TAG, "OCSP staple source: TLS 1.2 wire capture (CertificateStatus)$forcedNote")
            }
            if (sslSocket == null) {
                throw CertificateException(
                    "Revocation status unavailable: stapled OCSP responses are not accessible on this platform version " +
                        "for SSLEngine connections"
                )
            }
            val capture = WireOcspRegistry.lookup(sslSocket)
                ?: throw CertificateException(
                    "Revocation status unavailable: stapled OCSP responses are not accessible on this platform version " +
                        "for this connection (untracked SSLSocket)"
                )
            if (capture.negotiatedTls13 || session?.protocol.equals("TLSv1.3", ignoreCase = true)) {
                throw CertificateException(
                    "Revocation status unavailable: stapled OCSP responses are not accessible on this platform version " +
                        "for TLSv1.3 connections"
                )
            }
            capture.ocspResponse?.takeIf { it.isNotEmpty() }
                ?: throw CertificateException(
                    "Revocation status unavailable: server did not staple an OCSP response (OCSP stapling is required)"
                )
        }
        OcspStapleValidator.verify(
            chain = chain,
            stapledResponse = leafStaple,
            acceptedIssuers = delegate.acceptedIssuers
        )
    }

    internal sealed interface StapleReadResult {
        data class Available(val responses: List<ByteArray>) : StapleReadResult
        data class Unavailable(val reason: String, val cause: Throwable? = null) : StapleReadResult
    }

    companion object {
        private const val TAG = "NiapX509TrustManager"

        internal fun readStatusResponses(session: SSLSession?): StapleReadResult {
            if (session == null) {
                return StapleReadResult.Unavailable(
                    "Revocation status unavailable: unable to read the stapled OCSP response from the TLS session " +
                        "(platform API unavailable: no handshake session)"
                )
            }
            if (session !is ExtendedSSLSession) {
                runCatching {
                    Log.e(
                        TAG,
                        "Handshake session ${session.javaClass.name} does not extend ExtendedSSLSession; " +
                            "cannot read stapled OCSP responses"
                    )
                }
                return StapleReadResult.Unavailable(
                    "Revocation status unavailable: unable to read the stapled OCSP response from the TLS session " +
                        "(platform API unavailable)"
                )
            }
            return try {
                StapleReadResult.Available(readViaPublicApi(session))
            } catch (e: InvocationTargetException) {
                val target = e.targetException ?: e
                runCatching {
                    Log.e(TAG, "ExtendedSSLSession.getStatusResponses() threw an error", target)
                }
                StapleReadResult.Unavailable(
                    "Revocation status unavailable: unable to read the stapled OCSP response from the TLS session " +
                        "(platform API unavailable)",
                    target
                )
            } catch (e: LinkageError) {
                runCatching {
                    Log.e(TAG, "Failed to read stapled OCSP responses from ExtendedSSLSession.getStatusResponses()", e)
                }
                StapleReadResult.Unavailable(
                    "Revocation status unavailable: unable to read the stapled OCSP response from the TLS session " +
                        "(platform API unavailable)",
                    e
                )
            } catch (e: Exception) {
                runCatching {
                    Log.e(TAG, "Failed to read stapled OCSP responses from ExtendedSSLSession.getStatusResponses()", e)
                }
                StapleReadResult.Unavailable(
                    "Revocation status unavailable: unable to read the stapled OCSP response from the TLS session " +
                        "(platform API unavailable)",
                    e
                )
            }
        }

        private fun readViaPublicApi(session: ExtendedSSLSession): List<ByteArray> {
            val method = ExtendedSSLSession::class.java.getMethod("getStatusResponses")
            val raw = method.invoke(session) as? List<*> ?: return emptyList()
            return raw.mapNotNull { it as? ByteArray }
        }
    }
}
