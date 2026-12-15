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

import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.PublicKey
import java.security.cert.CertPath
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import java.security.cert.CertificateException
import java.security.cert.PKIXReason
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

/**
 * Minimal DER TLV reader and OID decoder using only public Java/Kotlin APIs.
 */
internal data class DerTlv(
    val tag: Int,
    val value: ByteArray,
    val fullEncoded: ByteArray
)

internal class DerReader(private val data: ByteArray) {
    private var pos = 0

    fun hasRemaining(): Boolean = pos < data.size

    fun readTlv(expectedTag: Int? = null): DerTlv {
        val start = pos
        require(pos < data.size) { "Unexpected end of DER input" }
        val tag = data[pos++].toInt() and 0xFF
        if (expectedTag != null) {
            require(tag == expectedTag) {
                "Expected DER tag 0x${expectedTag.toString(16)}, got 0x${tag.toString(16)}"
            }
        }
        require(pos < data.size) { "Truncated DER length" }
        val firstLen = data[pos++].toInt() and 0xFF
        val len = if ((firstLen and 0x80) == 0) {
            firstLen
        } else {
            val numBytes = firstLen and 0x7F
            require(numBytes in 1..4) { "Unsupported DER length encoding ($numBytes bytes)" }
            require(pos + numBytes <= data.size) { "Truncated DER multi-byte length" }
            var acc = 0
            for (i in 0 until numBytes) {
                acc = (acc shl 8) or (data[pos++].toInt() and 0xFF)
            }
            acc
        }
        require(len >= 0 && pos + len <= data.size) { "DER value exceeds input bounds" }
        val value = data.copyOfRange(pos, pos + len)
        pos += len
        val fullEncoded = data.copyOfRange(start, pos)
        return DerTlv(tag, value, fullEncoded)
    }
}

internal fun decodeDerOid(bytes: ByteArray): String {
    require(bytes.isNotEmpty()) { "Empty OID" }
    val first = bytes[0].toInt() and 0xFF
    val arc0 = minOf(first / 40, 2)
    val arc1 = first - arc0 * 40
    val sb = StringBuilder().append(arc0).append('.').append(arc1)
    var i = 1
    while (i < bytes.size) {
        var value = BigInteger.ZERO
        var b: Int
        do {
            require(i < bytes.size) { "Truncated OID subidentifier" }
            b = bytes[i++].toInt() and 0xFF
            value = value.shiftLeft(7).or(BigInteger.valueOf((b and 0x7F).toLong()))
        } while ((b and 0x80) != 0)
        sb.append('.').append(value)
    }
    return sb.toString()
}

/**
 * Shared revocation signature/key policy and chain resolution helpers used by both
 * [OcspStapleValidator] and [CrlValidator].
 */
internal object RevocationPolicy {

    val ALLOWED_SIGNATURE_OIDS: Set<String> = setOf(
        "1.2.840.10045.4.3.3",   // ecdsa-with-SHA384
        "1.2.840.10045.4.3.4",   // ecdsa-with-SHA512
        "1.2.840.113549.1.1.12", // sha384WithRSAEncryption
        "1.2.840.113549.1.1.13"  // sha512WithRSAEncryption
    )

    val ALLOWED_EC_FIELD_SIZES: Set<Int> = setOf(384, 521)
    const val MIN_RSA_KEY_BITS: Int = 3072

    fun enforceSignaturePolicy(
        signatureAlgOid: String,
        signerPublicKey: PublicKey,
        artifactLabel: String,
        signerLabel: String,
        certPath: CertPath? = null,
        certIndex: Int = -1
    ) {
        val effectiveIndex = if (certPath != null) certIndex else -1
        if (signatureAlgOid !in ALLOWED_SIGNATURE_OIDS) {
            val cpve = CertPathValidatorException(
                "$artifactLabel signature algorithm OID $signatureAlgOid is not permitted " +
                    "by FIA_X509_EXT.1.1 (allowed: $ALLOWED_SIGNATURE_OIDS)",
                null,
                certPath,
                effectiveIndex,
                BasicReason.ALGORITHM_CONSTRAINED
            )
            throw CertificateException(cpve.message, cpve)
        }

        when (signerPublicKey) {
            is ECPublicKey -> {
                val fieldSize = signerPublicKey.params?.curve?.field?.fieldSize ?: 0
                if (fieldSize !in ALLOWED_EC_FIELD_SIZES) {
                    val cpve = CertPathValidatorException(
                        "$signerLabel EC key field size $fieldSize bits is not permitted " +
                            "by FIA_X509_EXT.1.1 (must be P-384 or P-521)",
                        null,
                        certPath,
                        effectiveIndex,
                        BasicReason.ALGORITHM_CONSTRAINED
                    )
                    throw CertificateException(cpve.message, cpve)
                }
            }
            is RSAPublicKey -> {
                val bits = signerPublicKey.modulus.bitLength()
                if (bits < MIN_RSA_KEY_BITS) {
                    val cpve = CertPathValidatorException(
                        "$signerLabel RSA key size $bits bits is less than minimum $MIN_RSA_KEY_BITS bits " +
                            "required by FIA_X509_EXT.1.1",
                        null,
                        certPath,
                        effectiveIndex,
                        BasicReason.ALGORITHM_CONSTRAINED
                    )
                    throw CertificateException(cpve.message, cpve)
                }
            }
            else -> {
                val cpve = CertPathValidatorException(
                    "Unsupported $signerLabel public key algorithm: ${signerPublicKey.algorithm}",
                    null,
                    certPath,
                    effectiveIndex,
                    BasicReason.ALGORITHM_CONSTRAINED
                )
                throw CertificateException(cpve.message, cpve)
            }
        }
    }

    data class ResolvedChain(
        val pathCerts: List<X509Certificate>,
        val anchor: TrustAnchor,
        val anchorCert: X509Certificate,
        val leafIssuerCert: X509Certificate
    ) {
        fun issuerFor(index: Int): X509Certificate =
            if (index + 1 < pathCerts.size) pathCerts[index + 1] else anchorCert
    }

    fun resolvePathAndAnchor(
        chain: Array<out X509Certificate>,
        acceptedIssuers: Array<X509Certificate>,
        contextLabel: String = "revocation verification"
    ): ResolvedChain {
        if (chain.isEmpty()) {
            val cpve = CertPathValidatorException(
                "Certificate chain is empty",
                null,
                null,
                -1,
                BasicReason.UNDETERMINED_REVOCATION_STATUS
            )
            throw CertificateException(cpve.message, cpve)
        }

        val topCert = chain.last()
        val isTopSelfSigned = topCert.subjectX500Principal == topCert.issuerX500Principal

        if (isTopSelfSigned && chain.size >= 2) {
            return ResolvedChain(
                pathCerts = chain.dropLast(1),
                anchor = TrustAnchor(topCert, null),
                anchorCert = topCert,
                leafIssuerCert = chain[1]
            )
        }

        // Server omitted the root CA from the TLS chain — locate the anchor in acceptedIssuers.
        val anchorCert = findIssuerCert(topCert, acceptedIssuers)
            ?: if (isTopSelfSigned) topCert else null

        if (anchorCert == null) {
            val cpve = CertPathValidatorException(
                "Unable to locate trust anchor for $contextLabel (issuer=${topCert.issuerX500Principal.name})",
                null,
                null,
                -1,
                PKIXReason.NO_TRUST_ANCHOR
            )
            throw CertificateException(cpve.message, cpve)
        }

        val leafIssuerCert = if (chain.size >= 2) chain[1] else anchorCert
        return ResolvedChain(
            pathCerts = chain.toList(),
            anchor = TrustAnchor(anchorCert, null),
            anchorCert = anchorCert,
            leafIssuerCert = leafIssuerCert
        )
    }

    private fun findIssuerCert(
        cert: X509Certificate,
        candidates: Array<X509Certificate>
    ): X509Certificate? {
        val matching = candidates.filter { it.subjectX500Principal == cert.issuerX500Principal }
        if (matching.isEmpty()) return null
        for (candidate in matching) {
            try {
                cert.verify(candidate.publicKey)
                return candidate
            } catch (_: GeneralSecurityException) {
                // Try next candidate with the same subject DN
            }
        }
        return matching.first()
    }
}
