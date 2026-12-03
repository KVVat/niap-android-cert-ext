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

import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/**
 * Session-aware [X509ExtendedTrustManager] that delegates chain building/verification to [delegate],
 * applies [NiapCertValidator] checks, and enforces hard-fail offline OCSP stapling verification
 * (RFC 6066 / FIA_X509_EXT.1.1) on server handshakes.
 *
 * Note on TLS session resumption: resumed TLS sessions do not re-invoke [checkServerTrusted],
 * so certificate and stapled OCSP revocation checks run only on full handshakes.
 */
class NiapX509TrustManager(
    private val delegate: X509TrustManager,
    private val validator: NiapCertValidator = NiapCertValidator()
) : X509ExtendedTrustManager() {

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
            verifyStapledOcsp(chain, (socket as? SSLSocket)?.handshakeSession)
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
            verifyStapledOcsp(chain, engine?.handshakeSession)
        }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> {
        return delegate.acceptedIssuers
    }

    private fun verifyStapledOcsp(chain: Array<out X509Certificate>, session: SSLSession?) {
        val responses = extractStatusResponses(session)
        val leafStaple = responses.firstOrNull { it.isNotEmpty() }
            ?: throw CertificateException(
                "Revocation status unavailable: server did not staple an OCSP response (OCSP stapling is required)"
            )
        OcspStapleValidator.verify(
            chain = chain,
            stapledResponse = leafStaple,
            acceptedIssuers = delegate.acceptedIssuers
        )
    }

    companion object {
        internal fun extractStatusResponses(session: SSLSession?): List<ByteArray> {
            if (session == null) return emptyList()
            return try {
                val method = session.javaClass.getMethod("getStatusResponses")
                val raw = method.invoke(session) as? List<*> ?: return emptyList()
                raw.mapNotNull { it as? ByteArray }
            } catch (_: Exception) {
                emptyList()
            }
        }
    }
}
