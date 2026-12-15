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

import java.util.Locale

/**
 * A declared HTTP CRL distribution point domain rule from `<crl-domains>` in
 * `niap_security_config.xml`.
 *
 * When one or more [CrlDomainRule] entries are configured, CRL-based revocation checking is
 * enabled for certificates whose `cRLDistributionPoints` extension contains an `http://` URI
 * matching a declared domain (and permitted by the app's Android `network_security_config.xml`).
 */
data class CrlDomainRule(
    val host: String,
    val includeSubdomains: Boolean = false
) {
    /**
     * Returns true if [candidateHost] matches this rule.
     *
     * Matching is case-insensitive and ignores a single trailing DNS root dot.
     * Subdomain matching enforces a dot label boundary (so `evil-example.com` does not match
     * `example.com`) and never applies to IP address literals.
     */
    fun matches(candidateHost: String?): Boolean {
        val candidate = normalizeHostOrNull(candidateHost) ?: return false
        if (candidate == host) return true
        if (!includeSubdomains) return false
        if (isIpLiteral(host) || isIpLiteral(candidate)) return false
        return candidate.endsWith(".$host")
    }

    companion object {
        /**
         * Parses and normalizes a `<domain>` entry for `<crl-domains>`.
         *
         * @throws IllegalArgumentException if [rawHost] is empty or contains a scheme, path,
         *   port, wildcard, or whitespace.
         */
        fun parse(rawHost: String, includeSubdomains: Boolean = false): CrlDomainRule {
            val normalized = normalizeHostOrNull(rawHost)
                ?: throw IllegalArgumentException("CRL domain host must not be empty")
            require(!normalized.contains("://") && !normalized.contains('/') && !normalized.contains('?')) {
                "CRL domain '$rawHost' must be a bare host name (no scheme or path)"
            }
            require(!normalized.contains('*')) {
                "CRL domain '$rawHost' must not contain wildcards; use includeSubdomains=\"true\" instead"
            }
            require(!normalized.any { it.isWhitespace() }) {
                "CRL domain '$rawHost' must not contain whitespace"
            }
            // Reject host:port (allow bracketed IPv6 literals like [::1] only without port).
            val hasUnexpectedColon = if (normalized.startsWith("[") && normalized.endsWith("]")) {
                false
            } else {
                normalized.contains(':')
            }
            require(!hasUnexpectedColon) {
                "CRL domain '$rawHost' must be a host name without a port"
            }
            return CrlDomainRule(host = normalized, includeSubdomains = includeSubdomains)
        }

        internal fun normalizeHostOrNull(raw: String?): String? {
            if (raw == null) return null
            val trimmed = raw.trim().lowercase(Locale.ROOT).trimEnd('.')
            return trimmed.ifEmpty { null }
        }

        private fun isIpLiteral(host: String): Boolean {
            if (host.startsWith("[") && host.endsWith("]")) return true
            if (host.contains(':')) return true
            // IPv4 dotted quad check
            val parts = host.split('.')
            if (parts.size == 4 && parts.all { part ->
                    part.isNotEmpty() && part.length <= 3 && part.all { it.isDigit() }
                }
            ) {
                return true
            }
            return false
        }
    }
}
