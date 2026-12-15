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

import java.io.ByteArrayInputStream
import java.security.GeneralSecurityException
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.PKIXRevocationChecker
import java.security.cert.X509Certificate
import java.util.EnumSet

/**
 * Verifies a server-stapled OCSP response offline (no network access, hard fail)
 * using PKIX [PKIXRevocationChecker] and enforces FIA_X509_EXT.1.1 OCSP signature
 * and signer key constraints.
 */
internal object OcspStapleValidator {

    private const val OID_ID_PKIX_OCSP_BASIC = "1.3.6.1.5.5.7.48.1.1"

    /**
     * Verifies [stapledResponse] for the leaf certificate (`chain[0]`) with no network access.
     *
     * @throws CertificateException whose cause is a [CertPathValidatorException] on any failure.
     */
    fun verify(
        chain: Array<out X509Certificate>,
        stapledResponse: ByteArray,
        acceptedIssuers: Array<X509Certificate> = emptyArray()
    ) {
        val resolved = RevocationPolicy.resolvePathAndAnchor(
            chain = chain,
            acceptedIssuers = acceptedIssuers,
            contextLabel = "OCSP verification"
        )
        val leaf = chain[0]

        val cf = CertificateFactory.getInstance("X.509")
        val certPath = try {
            cf.generateCertPath(resolved.pathCerts)
        } catch (e: GeneralSecurityException) {
            val cpve = CertPathValidatorException(
                "Failed to build CertPath for OCSP verification: ${e.message}",
                e,
                null,
                -1,
                BasicReason.UNDETERMINED_REVOCATION_STATUS
            )
            throw CertificateException(cpve.message, cpve)
        }

        try {
            val cpv = CertPathValidator.getInstance("PKIX")
            val revChecker = cpv.revocationChecker as PKIXRevocationChecker
            revChecker.options = EnumSet.of(
                PKIXRevocationChecker.Option.ONLY_END_ENTITY,
                PKIXRevocationChecker.Option.NO_FALLBACK
            )
            revChecker.ocspResponses = mapOf(leaf to stapledResponse)

            val params = PKIXParameters(setOf(resolved.anchor)).apply {
                isRevocationEnabled = false
                addCertPathChecker(revChecker)
            }
            cpv.validate(certPath, params)
        } catch (e: CertPathValidatorException) {
            throw CertificateException(
                "Stapled OCSP verification failed (${e.reason}): ${e.message}",
                e
            )
        } catch (e: GeneralSecurityException) {
            val cpve = CertPathValidatorException(
                "Stapled OCSP verification failed: ${e.message}",
                e,
                certPath,
                0,
                BasicReason.UNDETERMINED_REVOCATION_STATUS
            )
            throw CertificateException(cpve.message, cpve)
        }

        enforceOcspSignaturePolicy(stapledResponse, resolved.leafIssuerCert, certPath)
    }

    private fun enforceOcspSignaturePolicy(
        stapledResponse: ByteArray,
        issuerCert: X509Certificate,
        certPath: java.security.cert.CertPath
    ) {
        val parsed = try {
            parseBasicOcspResponse(stapledResponse)
        } catch (e: IllegalArgumentException) {
            val cpve = CertPathValidatorException(
                "Malformed DER in stapled OCSP response: ${e.message}",
                e,
                certPath,
                0,
                BasicReason.UNDETERMINED_REVOCATION_STATUS
            )
            throw CertificateException(cpve.message, cpve)
        }

        val signerCert = parsed.embeddedCerts.firstOrNull() ?: issuerCert
        RevocationPolicy.enforceSignaturePolicy(
            signatureAlgOid = parsed.signatureAlgOid,
            signerPublicKey = signerCert.publicKey,
            artifactLabel = "OCSP response",
            signerLabel = "OCSP signer",
            certPath = certPath,
            certIndex = 0
        )
    }

    internal data class ParsedBasicOcsp(
        val signatureAlgOid: String,
        val embeddedCerts: List<X509Certificate>
    )

    internal fun parseBasicOcspResponse(der: ByteArray): ParsedBasicOcsp {
        val outer = DerReader(der).readTlv(expectedTag = 0x30)
        val outerReader = DerReader(outer.value)

        // responseStatus ENUMERATED
        val statusTlv = outerReader.readTlv(expectedTag = 0x0A)
        val status = if (statusTlv.value.size == 1) statusTlv.value[0].toInt() and 0xFF else -1
        require(status == 0) { "OCSPResponseStatus is not successful (status=$status)" }

        // responseBytes [0] EXPLICIT ResponseBytes
        require(outerReader.hasRemaining()) { "Missing responseBytes in OCSPResponse" }
        val respBytesTag = outerReader.readTlv(expectedTag = 0xA0)
        val respBytesSeq = DerReader(respBytesTag.value).readTlv(expectedTag = 0x30)
        val respBytesReader = DerReader(respBytesSeq.value)

        val responseTypeOid = decodeDerOid(respBytesReader.readTlv(expectedTag = 0x06).value)
        require(responseTypeOid == OID_ID_PKIX_OCSP_BASIC) {
            "Unsupported OCSP responseType OID: $responseTypeOid"
        }
        val responseOctets = respBytesReader.readTlv(expectedTag = 0x04).value

        // BasicOCSPResponse ::= SEQUENCE { tbsResponseData, signatureAlgorithm, signature, certs [0] OPTIONAL }
        val basicSeq = DerReader(responseOctets).readTlv(expectedTag = 0x30)
        val basicReader = DerReader(basicSeq.value)

        // 1. tbsResponseData SEQUENCE
        basicReader.readTlv(expectedTag = 0x30)

        // 2. signatureAlgorithm AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
        val sigAlgSeq = basicReader.readTlv(expectedTag = 0x30)
        val sigAlgOid = decodeDerOid(DerReader(sigAlgSeq.value).readTlv(expectedTag = 0x06).value)

        // 3. signature BIT STRING
        basicReader.readTlv(expectedTag = 0x03)

        // 4. certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL
        val certs = mutableListOf<X509Certificate>()
        if (basicReader.hasRemaining()) {
            val certsWrapper = basicReader.readTlv(expectedTag = 0xA0)
            val certsSeq = DerReader(certsWrapper.value).readTlv(expectedTag = 0x30)
            val certsReader = DerReader(certsSeq.value)
            val cf = CertificateFactory.getInstance("X.509")
            while (certsReader.hasRemaining()) {
                val certTlv = certsReader.readTlv(expectedTag = 0x30)
                val cert = cf.generateCertificate(ByteArrayInputStream(certTlv.fullEncoded)) as X509Certificate
                certs.add(cert)
            }
        }

        return ParsedBasicOcsp(sigAlgOid, certs)
    }
}
