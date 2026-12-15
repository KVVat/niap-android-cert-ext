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

import android.security.NetworkSecurityPolicy
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URI
import java.net.URISyntaxException
import java.net.URL
import java.security.GeneralSecurityException
import java.security.cert.CRLException
import java.security.cert.CertPath
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.ConcurrentHashMap

/**
 * Checks whether cleartext HTTP traffic is permitted for a given host under the app's
 * Android Network Security Policy. Injectable for JVM unit tests.
 */
internal fun interface CleartextPolicyChecker {
    fun isCleartextTrafficPermitted(host: String): Boolean
}

/**
 * Fetches raw CRL bytes over HTTP for a validated URL. Injectable for JVM unit tests.
 */
internal fun interface CrlHttpFetcher {
    @Throws(IOException::class, CertificateException::class)
    fun fetch(
        url: String,
        crlDomains: List<CrlDomainRule>,
        cleartextChecker: CleartextPolicyChecker
    ): ByteArray
}

/**
 * Per-process in-memory CRL cache with `nextUpdate` expiration, anti-rollback protection
 * (CRL number / `thisUpdate`), and per-URL locking to deduplicate concurrent fetches.
 */
internal class CrlCache(private val maxEntries: Int = DEFAULT_MAX_ENTRIES) {

    internal data class CachedCrl(
        val crl: X509CRL,
        val crlNumber: BigInteger?,
        val thisUpdateMs: Long,
        val nextUpdateMs: Long
    )

    private val entries = ConcurrentHashMap<String, CachedCrl>()
    private val urlLocks = ConcurrentHashMap<String, Any>()

    fun lockFor(url: String): Any = urlLocks.computeIfAbsent(url) { Any() }

    fun get(url: String): CachedCrl? = entries[url]

    fun getFresh(url: String, nowMs: Long): CachedCrl? {
        val cached = entries[url] ?: return null
        return if (nowMs < cached.nextUpdateMs) cached else null
    }

    /**
     * Checks that [candidate] is not older than an existing cached CRL for [url], then stores it.
     *
     * @throws CertificateException wrapping [CertPathValidatorException] if a rollback is detected.
     */
    fun putIfNotOlder(
        url: String,
        candidate: CachedCrl,
        certPath: CertPath? = null,
        certIndex: Int = -1
    ) {
        val existing = entries[url]
        if (existing != null && isOlderThan(candidate, existing)) {
            val cpve = CertPathValidatorException(
                "CRL rollback detected for $url: fetched CRL " +
                    "(crlNumber=${candidate.crlNumber}, thisUpdate=${Date(candidate.thisUpdateMs)}) " +
                    "is older than cached CRL " +
                    "(crlNumber=${existing.crlNumber}, thisUpdate=${Date(existing.thisUpdateMs)})",
                null,
                certPath,
                if (certPath != null) certIndex else -1,
                BasicReason.UNDETERMINED_REVOCATION_STATUS
            )
            throw CertificateException(cpve.message, cpve)
        }
        evictIfNeeded(candidate.thisUpdateMs)
        entries[url] = candidate
    }

    fun clear() {
        entries.clear()
        urlLocks.clear()
    }

    internal fun size(): Int = entries.size

    private fun isOlderThan(candidate: CachedCrl, existing: CachedCrl): Boolean {
        if (candidate.crlNumber != null && existing.crlNumber != null) {
            return candidate.crlNumber < existing.crlNumber
        }
        return candidate.thisUpdateMs < existing.thisUpdateMs
    }

    private fun evictIfNeeded(nowMs: Long) {
        if (entries.size < maxEntries) return
        // First remove expired entries.
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val e = iterator.next()
            if (nowMs >= e.value.nextUpdateMs) {
                iterator.remove()
            }
        }
        // If still at capacity, evict the entry with the earliest nextUpdate.
        if (entries.size >= maxEntries) {
            val oldestKey = entries.entries.minByOrNull { it.value.nextUpdateMs }?.key
            if (oldestKey != null) {
                entries.remove(oldestKey)
            }
        }
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES = 64
    }
}

/**
 * Fetches, caches, and validates X.509 CRLs for NIAP FIA_X509_EXT.1 revocation checking.
 *
 * Uses only public Android/Java SDK APIs (no BouncyCastle, no non-SDK reflection).
 */
internal object CrlValidator {

    const val OID_CRL_DISTRIBUTION_POINTS = "2.5.29.31"
    const val OID_CRL_NUMBER = "2.5.29.20"

    /** KeyUsage bit index for cRLSign (RFC 5280 Section 4.2.1.3). */
    private const val KEY_USAGE_CRL_SIGN_BIT = 6

    /**
     * Allowed forward clock skew for `thisUpdate` (5 minutes).
     * Expiry (`nextUpdate`) is enforced strictly (`now < nextUpdate`) with zero grace period
     * so expired CRLs are always rejected immediately.
     */
    const val THIS_UPDATE_CLOCK_SKEW_MS: Long = 5L * 60L * 1000L

    const val CONNECT_TIMEOUT_MS: Int = 5_000
    const val READ_TIMEOUT_MS: Int = 5_000
    const val MAX_CRL_BYTES: Int = 10 * 1024 * 1024 // 10 MiB
    const val MAX_REDIRECTS: Int = 3

    internal val defaultCache: CrlCache = CrlCache()

    internal val defaultCleartextChecker: CleartextPolicyChecker = CleartextPolicyChecker { host ->
        NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted(host)
    }

    internal val defaultFetcher: CrlHttpFetcher = CrlHttpFetcher { url, crlDomains, cleartextChecker ->
        fetchOverHttp(url, crlDomains, cleartextChecker)
    }

    /**
     * Extracts usable `http://` CRL distribution point URIs from [cert]'s
     * `cRLDistributionPoints` extension (OID 2.5.29.31).
     *
     * Non-HTTP URIs (such as `ldap://` or `https://`), `nameRelativeToCRLIssuer`,
     * partial-reason distribution points (`reasons`), and indirect distribution points
     * (`cRLIssuer`) are skipped.
     */
    fun extractHttpCrlUrls(cert: X509Certificate): List<String> {
        val extBytes = cert.getExtensionValue(OID_CRL_DISTRIBUTION_POINTS) ?: return emptyList()
        return parseHttpCrlUrlsFromExtensionValue(extBytes)
    }

    internal fun parseHttpCrlUrlsFromExtensionValue(extValueDer: ByteArray): List<String> {
        val urls = LinkedHashSet<String>()
        val outerOctet = DerReader(extValueDer).readTlv(expectedTag = 0x04)
        val cdpSeq = DerReader(outerOctet.value).readTlv(expectedTag = 0x30)
        val cdpReader = DerReader(cdpSeq.value)

        while (cdpReader.hasRemaining()) {
            val dpTlv = cdpReader.readTlv(expectedTag = 0x30)
            val dpReader = DerReader(dpTlv.value)

            var dpNameTlv: DerTlv? = null
            var hasReasons = false
            var hasCrlIssuer = false

            while (dpReader.hasRemaining()) {
                val field = dpReader.readTlv()
                when (field.tag) {
                    0xA0 -> dpNameTlv = field // distributionPoint [0] DistributionPointName
                    0x81 -> hasReasons = true // reasons [1] IMPLICIT ReasonFlags
                    0xA2 -> hasCrlIssuer = true // cRLIssuer [2] IMPLICIT GeneralNames
                }
            }

            // Skip indirect CRLs and partial-reason distribution points.
            if (hasReasons || hasCrlIssuer || dpNameTlv == null) continue

            val nameReader = DerReader(dpNameTlv.value)
            if (!nameReader.hasRemaining()) continue
            val choice = nameReader.readTlv()
            if (choice.tag != 0xA0) {
                // Only fullName [0] GeneralNames is supported; skip nameRelativeToCRLIssuer [1].
                continue
            }

            val gnReader = DerReader(choice.value)
            while (gnReader.hasRemaining()) {
                val gn = gnReader.readTlv()
                if (gn.tag == 0x86) { // uniformResourceIdentifier [6] IMPLICIT IA5String
                    val rawUri = String(gn.value, Charsets.US_ASCII).trim()
                    val parsed = try {
                        URI(rawUri)
                    } catch (_: URISyntaxException) {
                        null
                    }
                    if (parsed != null &&
                        parsed.scheme.equals("http", ignoreCase = true) &&
                        !parsed.host.isNullOrBlank()
                    ) {
                        urls.add(rawUri)
                    }
                }
            }
        }
        return urls.toList()
    }

    /**
     * Extracts the CRL Number extension (OID 2.5.29.20) if present, or null.
     */
    internal fun extractCrlNumber(crl: X509CRL): BigInteger? {
        val extBytes = crl.getExtensionValue(OID_CRL_NUMBER) ?: return null
        return try {
            val outerOctet = DerReader(extBytes).readTlv(expectedTag = 0x04)
            val intTlv = DerReader(outerOctet.value).readTlv(expectedTag = 0x02)
            BigInteger(intTlv.value)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /**
     * Verifies the revocation status of [cert] (issued by [issuerCert]) using an HTTP CRL
     * from its `cRLDistributionPoints` extension.
     *
     * Fails closed with a [CertificateException] wrapping a [CertPathValidatorException]
     * on any error or if the certificate is revoked.
     */
    fun verifyCertificate(
        cert: X509Certificate,
        issuerCert: X509Certificate,
        crlDomains: List<CrlDomainRule>,
        missingCdpPrefix: String = "Revocation status unavailable",
        certPath: CertPath? = null,
        certIndex: Int = -1,
        nowMs: Long = System.currentTimeMillis(),
        cache: CrlCache = defaultCache,
        fetcher: CrlHttpFetcher = defaultFetcher,
        cleartextChecker: CleartextPolicyChecker = defaultCleartextChecker
    ) {
        val effectiveIndex = if (certPath != null) certIndex else -1
        val urls = try {
            extractHttpCrlUrls(cert)
        } catch (e: IllegalArgumentException) {
            val cpve = CertPathValidatorException(
                "Malformed cRLDistributionPoints extension in certificate " +
                    "(${cert.subjectX500Principal.name}): ${e.message}",
                e,
                certPath,
                effectiveIndex,
                BasicReason.UNDETERMINED_REVOCATION_STATUS
            )
            throw CertificateException(cpve.message, cpve)
        }

        if (urls.isEmpty()) {
            val cpve = CertPathValidatorException(
                "$missingCdpPrefix: certificate (${cert.subjectX500Principal.name}) " +
                    "has no usable http:// CRL distribution point URI",
                null,
                certPath,
                effectiveIndex,
                BasicReason.UNDETERMINED_REVOCATION_STATUS
            )
            throw CertificateException(cpve.message, cpve)
        }

        var lastError: CertificateException? = null
        for (url in urls) {
            try {
                verifyAgainstUrl(
                    cert = cert,
                    issuerCert = issuerCert,
                    url = url,
                    crlDomains = crlDomains,
                    certPath = certPath,
                    certIndex = certIndex,
                    nowMs = nowMs,
                    cache = cache,
                    fetcher = fetcher,
                    cleartextChecker = cleartextChecker
                )
                return
            } catch (e: CertificateException) {
                // Never try alternate URLs if the certificate is confirmed revoked.
                val cpve = e.cause as? CertPathValidatorException
                if (cpve?.reason == BasicReason.REVOKED) {
                    throw e
                }
                lastError = e
            }
        }

        throw lastError ?: failUndetermined(
            "Revocation status unavailable: unable to verify CRL for certificate " +
                "(${cert.subjectX500Principal.name})",
            certPath = certPath,
            certIndex = certIndex
        )
    }

    private fun verifyAgainstUrl(
        cert: X509Certificate,
        issuerCert: X509Certificate,
        url: String,
        crlDomains: List<CrlDomainRule>,
        certPath: CertPath?,
        certIndex: Int,
        nowMs: Long,
        cache: CrlCache,
        fetcher: CrlHttpFetcher,
        cleartextChecker: CleartextPolicyChecker
    ) {
        // Validate URL scheme, declared domain allowlist, and cleartext policy before touching cache/network.
        validateCrlUrlPolicy(url, crlDomains, cleartextChecker, certPath, certIndex)

        val lock = cache.lockFor(url)
        val crl: X509CRL = synchronized(lock) {
            val cached = cache.getFresh(url, nowMs)
            if (cached != null) {
                validateCrl(cached.crl, cert, issuerCert, url, nowMs, certPath, certIndex)
                cached.crl
            } else {
                val rawBytes = try {
                    fetcher.fetch(url, crlDomains, cleartextChecker)
                } catch (e: CertificateException) {
                    throw e
                } catch (e: IOException) {
                    throw failUndetermined(
                        "Revocation status unavailable: failed to fetch CRL from $url: ${e.message}",
                        cause = e,
                        certPath = certPath,
                        certIndex = certIndex
                    )
                }
                val parsedCrl = parseX509Crl(rawBytes, url, certPath, certIndex)
                validateCrl(parsedCrl, cert, issuerCert, url, nowMs, certPath, certIndex)
                val entry = CrlCache.CachedCrl(
                    crl = parsedCrl,
                    crlNumber = extractCrlNumber(parsedCrl),
                    thisUpdateMs = parsedCrl.thisUpdate.time,
                    nextUpdateMs = parsedCrl.nextUpdate.time
                )
                cache.putIfNotOlder(url, entry, certPath, certIndex)
                parsedCrl
            }
        }

        checkNotRevoked(crl, cert, url, certPath, certIndex)
    }

    internal fun validateCrlUrlPolicy(
        urlString: String,
        crlDomains: List<CrlDomainRule>,
        cleartextChecker: CleartextPolicyChecker,
        certPath: CertPath? = null,
        certIndex: Int = -1
    ): URI {
        val uri = try {
            URI(urlString)
        } catch (e: URISyntaxException) {
            throw failUndetermined(
                "Revocation status unavailable: invalid CRL URI '$urlString': ${e.message}",
                cause = e,
                certPath = certPath,
                certIndex = certIndex
            )
        }
        if (!uri.scheme.equals("http", ignoreCase = true)) {
            throw failUndetermined(
                "Revocation status unavailable: CRL URI '$urlString' must use http://",
                certPath = certPath,
                certIndex = certIndex
            )
        }
        val host = uri.host
        if (host.isNullOrBlank()) {
            throw failUndetermined(
                "Revocation status unavailable: CRL URI '$urlString' has no host",
                certPath = certPath,
                certIndex = certIndex
            )
        }
        if (crlDomains.none { it.matches(host) }) {
            throw failUndetermined(
                "Revocation status unavailable: CRL distribution point host '$host' ($urlString) " +
                    "is not declared in <crl-domains>",
                certPath = certPath,
                certIndex = certIndex
            )
        }
        if (!cleartextChecker.isCleartextTrafficPermitted(host)) {
            throw failUndetermined(
                "Revocation status unavailable: cleartext HTTP traffic to CRL host '$host' ($urlString) " +
                    "is blocked by the app's network security policy; permit cleartextTrafficPermitted=\"true\" " +
                    "for '$host' in network_security_config.xml",
                certPath = certPath,
                certIndex = certIndex
            )
        }
        return uri
    }

    internal fun fetchOverHttp(
        initialUrl: String,
        crlDomains: List<CrlDomainRule>,
        cleartextChecker: CleartextPolicyChecker,
        connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
        readTimeoutMs: Int = READ_TIMEOUT_MS,
        maxBytes: Int = MAX_CRL_BYTES
    ): ByteArray {
        var currentUrl = initialUrl
        for (hop in 0..MAX_REDIRECTS) {
            val currentUri = validateCrlUrlPolicy(currentUrl, crlDomains, cleartextChecker)
            val connection = (URL(currentUrl).openConnection() as? HttpURLConnection)
                ?: throw IOException("URL did not open an HttpURLConnection: $currentUrl")
            try {
                connection.requestMethod = "GET"
                connection.connectTimeout = connectTimeoutMs
                connection.readTimeout = readTimeoutMs
                connection.instanceFollowRedirects = false
                connection.useCaches = false

                val code = connection.responseCode
                if (code == HttpURLConnection.HTTP_MOVED_PERM ||
                    code == HttpURLConnection.HTTP_MOVED_TEMP ||
                    code == HttpURLConnection.HTTP_SEE_OTHER ||
                    code == 307 ||
                    code == 308
                ) {
                    if (hop == MAX_REDIRECTS) {
                        throw IOException("Too many redirects (>$MAX_REDIRECTS) fetching CRL from $initialUrl")
                    }
                    val location = connection.getHeaderField("Location")
                        ?: throw IOException("HTTP $code redirect without Location header from $currentUrl")
                    currentUrl = currentUri.resolve(location).toString()
                    continue
                }
                if (code != HttpURLConnection.HTTP_OK) {
                    throw IOException("HTTP $code fetching CRL from $currentUrl")
                }

                val declaredLength = connection.contentLengthLong
                if (declaredLength > maxBytes) {
                    throw IOException(
                        "CRL response from $currentUrl exceeds maximum size ($declaredLength > $maxBytes bytes)"
                    )
                }

                return connection.inputStream.use { input ->
                    readBounded(input, maxBytes, currentUrl)
                }
            } finally {
                connection.disconnect()
            }
        }
        throw IOException("Failed to fetch CRL from $initialUrl")
    }

    private fun readBounded(input: java.io.InputStream, maxBytes: Int, url: String): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                throw IOException("CRL response from $url exceeds maximum size ($maxBytes bytes)")
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    internal fun parseX509Crl(
        rawBytes: ByteArray,
        url: String,
        certPath: CertPath? = null,
        certIndex: Int = -1
    ): X509CRL {
        if (rawBytes.isEmpty()) {
            throw failUndetermined(
                "CRL verification failed for $url: empty CRL response",
                certPath = certPath,
                certIndex = certIndex
            )
        }
        return try {
            val cf = CertificateFactory.getInstance("X.509")
            val crl = cf.generateCRL(ByteArrayInputStream(rawBytes))
            crl as? X509CRL ?: throw failUndetermined(
                "CRL verification failed for $url: parsed CRL is not an X509CRL",
                certPath = certPath,
                certIndex = certIndex
            )
        } catch (e: CRLException) {
            throw failUndetermined(
                "CRL verification failed for $url: failed to parse X.509 CRL: ${e.message}",
                cause = e,
                certPath = certPath,
                certIndex = certIndex
            )
        } catch (e: CertificateException) {
            throw failUndetermined(
                "CRL verification failed for $url: failed to initialize X.509 CertificateFactory: ${e.message}",
                cause = e,
                certPath = certPath,
                certIndex = certIndex
            )
        }
    }

    /**
     * Validates a parsed [X509CRL] against [cert] and [issuerCert]:
     * 1. Issuer DN matches [cert]'s issuer DN (and [issuerCert]'s subject DN).
     * 2. [issuerCert] has KeyUsage `cRLSign` set (MDFPP 3.3 FIA_X509_EXT.1 Test 63).
     * 3. CRL signature algorithm and issuer public key meet the FIA_X509_EXT.1.1 policy.
     * 4. Cryptographic signature verifies with [issuerCert]'s public key.
     * 5. No unsupported critical CRL extensions (e.g. delta CRL indicator, issuing distribution point).
     * 6. `thisUpdate` and `nextUpdate` are present and valid (`thisUpdate <= now + skew` and `now < nextUpdate`).
     */
    internal fun validateCrl(
        crl: X509CRL,
        cert: X509Certificate,
        issuerCert: X509Certificate,
        url: String,
        nowMs: Long = System.currentTimeMillis(),
        certPath: CertPath? = null,
        certIndex: Int = -1
    ) {
        val effectiveIndex = if (certPath != null) certIndex else -1

        // 1. Issuer DN must match checked certificate's issuer DN.
        if (crl.issuerX500Principal != cert.issuerX500Principal) {
            throw failUndetermined(
                "CRL verification failed for $url: CRL issuer (${crl.issuerX500Principal.name}) " +
                    "does not match certificate issuer (${cert.issuerX500Principal.name})",
                certPath = certPath,
                certIndex = certIndex
            )
        }
        if (issuerCert.subjectX500Principal != cert.issuerX500Principal) {
            throw failUndetermined(
                "CRL verification failed for $url: issuer certificate subject " +
                    "(${issuerCert.subjectX500Principal.name}) does not match certificate issuer " +
                    "(${cert.issuerX500Principal.name})",
                certPath = certPath,
                certIndex = certIndex
            )
        }

        // 2. Issuer certificate must have KeyUsage.cRLSign (bit 6) set (FIA_X509_EXT.1 Test 63).
        val keyUsage = issuerCert.keyUsage
        if (keyUsage == null || keyUsage.size <= KEY_USAGE_CRL_SIGN_BIT || !keyUsage[KEY_USAGE_CRL_SIGN_BIT]) {
            val cpve = CertPathValidatorException(
                "CRL verification failed for $url: issuer certificate " +
                    "(${issuerCert.subjectX500Principal.name}) does not have the KeyUsage cRLSign bit set " +
                    "(required by FIA_X509_EXT.1)",
                null,
                certPath,
                effectiveIndex,
                BasicReason.INVALID_SIGNATURE
            )
            throw CertificateException(cpve.message, cpve)
        }

        // 3. Signature algorithm and issuer public key policy (same as stapled OCSP).
        RevocationPolicy.enforceSignaturePolicy(
            signatureAlgOid = crl.sigAlgOID,
            signerPublicKey = issuerCert.publicKey,
            artifactLabel = "CRL ($url)",
            signerLabel = "CRL issuer",
            certPath = certPath,
            certIndex = effectiveIndex
        )

        // 4. Cryptographic signature verification.
        try {
            crl.verify(issuerCert.publicKey)
        } catch (e: GeneralSecurityException) {
            val cpve = CertPathValidatorException(
                "CRL signature verification failed for $url: ${e.message}",
                e,
                certPath,
                effectiveIndex,
                BasicReason.INVALID_SIGNATURE
            )
            throw CertificateException(cpve.message, cpve)
        }

        // 5. Reject CRLs with unsupported critical extensions (delta CRL, issuing distribution point, etc.).
        val criticalOids = crl.criticalExtensionOIDs
        if (!criticalOids.isNullOrEmpty()) {
            throw failUndetermined(
                "CRL verification failed for $url: CRL contains unsupported critical extension(s): " +
                    criticalOids.sorted().joinToString(", "),
                certPath = certPath,
                certIndex = certIndex
            )
        }

        // 6. Validity window: thisUpdate <= now + skew and now < nextUpdate (nextUpdate required).
        val thisUpdate = crl.thisUpdate ?: throw failUndetermined(
            "CRL verification failed for $url: CRL is missing required thisUpdate field",
            certPath = certPath,
            certIndex = certIndex
        )
        val nextUpdate = crl.nextUpdate ?: throw failUndetermined(
            "CRL verification failed for $url: CRL is missing required nextUpdate field",
            certPath = certPath,
            certIndex = certIndex
        )
        if (thisUpdate.time > nowMs + THIS_UPDATE_CLOCK_SKEW_MS) {
            val cpve = CertPathValidatorException(
                "CRL verification failed for $url: CRL is not yet valid (thisUpdate=$thisUpdate)",
                null,
                certPath,
                effectiveIndex,
                BasicReason.NOT_YET_VALID
            )
            throw CertificateException(cpve.message, cpve)
        }
        if (nowMs >= nextUpdate.time) {
            val cpve = CertPathValidatorException(
                "CRL verification failed for $url: CRL is expired (nextUpdate=$nextUpdate)",
                null,
                certPath,
                effectiveIndex,
                BasicReason.EXPIRED
            )
            throw CertificateException(cpve.message, cpve)
        }
    }

    internal fun checkNotRevoked(
        crl: X509CRL,
        cert: X509Certificate,
        url: String,
        certPath: CertPath? = null,
        certIndex: Int = -1
    ) {
        val entry = crl.getRevokedCertificate(cert) ?: return
        val reason = entry.revocationReason
        val reasonSuffix = if (reason != null) " (reason=$reason)" else ""
        val serialHex = cert.serialNumber.toString(16)
        val cpve = CertPathValidatorException(
            "Certificate (serial=$serialHex, subject=${cert.subjectX500Principal.name}) " +
                "is revoked according to CRL $url$reasonSuffix",
            null,
            certPath,
            if (certPath != null) certIndex else -1,
            BasicReason.REVOKED
        )
        throw CertificateException(cpve.message, cpve)
    }

    private fun failUndetermined(
        message: String,
        cause: Throwable? = null,
        certPath: CertPath? = null,
        certIndex: Int = -1
    ): CertificateException {
        val cpve = CertPathValidatorException(
            message,
            cause,
            certPath,
            if (certPath != null) certIndex else -1,
            BasicReason.UNDETERMINED_REVOCATION_STATUS
        )
        return CertificateException(cpve.message, cpve)
    }
}
