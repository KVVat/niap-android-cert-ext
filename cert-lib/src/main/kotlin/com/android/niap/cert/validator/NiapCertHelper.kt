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

import android.content.Context
import android.util.Log
import org.xmlpull.v1.XmlPullParser
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import java.security.KeyStore
import okhttp3.OkHttpClient
import okhttp3.ConnectionSpec
import okhttp3.TlsVersion

/**
 * Helper class to create secure network objects using NiapCertValidator.
 */
class NiapCertHelper private constructor(
    private val validator: NiapCertValidator = NiapCertValidator(),
    private val allowedCipherSuites: List<NiapTlsPolicy.CipherSuite> = NiapTlsPolicy.APPROVED_SUITES,
    private val trustAnchorPolicy: TrustAnchorOptions = TrustAnchorOptions.BOTH_CA,
    private val enforceTls12: Boolean = false,
    private val requireExtendedMasterSecret: Boolean = true
) {
    enum class TrustAnchorOptions {
        USER_CA_ONLY,
        BOTH_CA,
        SYSTEM_CA_ONLY
    }
    
    /**
     * Validates that the URL uses HTTPS.
     */
    fun validateUrl(url: String) {
        validator.validateUrl(url)
    }

    companion object {
        @Volatile
        private var instance: NiapCertHelper? = null

        /**
         * Resets the singleton instance. Used for testing.
         */
        fun resetInstance() {
            instance = null
        }

        /**
         * Gets the singleton instance of NiapCertHelper, initializing it from XML config if necessary.
         */
        fun getInstance(context: Context): NiapCertHelper {
            return instance ?: synchronized(this) {
                instance ?: fromConfig(context).also { instance = it }
            }
        }
        /**
         * Creates a NiapCertHelper by loading configuration from res/xml/niap_security_config.xml.
         */
        fun fromConfig(context: Context): NiapCertHelper {
            val resId = context.resources.getIdentifier("niap_security_config", "xml", context.packageName)
            val parser = if (resId != 0) {
                context.resources.getXml(resId)
            } else {
                val libResId = context.resources.getIdentifier("niap_security_config", "xml", "com.android.niap.cert.validator")
                if (libResId != 0) {
                    context.resources.getXml(libResId)
                } else {
                    throw IllegalStateException("niap_security_config.xml not found")
                }
            }
            
            var strictSigAlg = true
            val prohibitedTlds = mutableSetOf<String>()
            val allowedCiphers = mutableListOf<String>()
            var trustAnchorPolicy = TrustAnchorOptions.BOTH_CA
            var enforceMandatoryExtensions = true
            var enforceEku = true
            var enforceCaConstraints = true
            var enforceTls12 = false
            var requireExtendedMasterSecret = true
            var requiredEkus = listOf("serverAuth")
            
            var eventType = parser.eventType
            var currentTag = ""
            
            while (eventType != XmlPullParser.END_DOCUMENT) {
                when (eventType) {
                    XmlPullParser.START_TAG -> {
                        currentTag = parser.name
                    }
                    XmlPullParser.TEXT -> {
                        val text = parser.text.trim()
                        if (text.isNotEmpty()) {
                            when (currentTag) {
                                "niap-rfc8603-strict-sigalg" -> {
                                    strictSigAlg = text.toBoolean()
                                }
                                "tld" -> {
                                    prohibitedTlds.add(text)
                                }
                                "cipher" -> {
                                    allowedCiphers.add(text)
                                }
                                "trust-anchor-policy" -> {
                                    trustAnchorPolicy = TrustAnchorOptions.valueOf(text.uppercase())
                                }
                                "enforce-mandatory-extensions" -> {
                                    enforceMandatoryExtensions = text.toBoolean()
                                }
                                "enforce-eku" -> {
                                    enforceEku = text.toBoolean()
                                }
                                "enforce-ca-constraints" -> {
                                    enforceCaConstraints = text.toBoolean()
                                }
                                "enforce-tls-1-2" -> {
                                    enforceTls12 = text.toBoolean()
                                }
                                "require-extended-master-secret" -> {
                                    requireExtendedMasterSecret = text.toBoolean()
                                }
                                "required-eku" -> {
                                    requiredEkus = text.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                                }
                            }
                        }
                    }
                    XmlPullParser.END_TAG -> {
                        currentTag = ""
                    }
                }
                eventType = parser.next()
            }
            
           
            val validator = NiapCertValidator(
                strictSigAlg = strictSigAlg,
                prohibitedTldWildcards = prohibitedTlds,
                enforceCaConstraints = enforceCaConstraints,
                enforceMandatoryExtensions = enforceMandatoryExtensions,
                enforceEku = enforceEku,
                requiredEkus = requiredEkus
            )
            val resolvedSuites = NiapTlsPolicy.resolveAllowedCipherSuites(allowedCiphers)
            return NiapCertHelper(
                validator,
                resolvedSuites,
                trustAnchorPolicy,
                enforceTls12,
                requireExtendedMasterSecret
            )
        }
    }

    /**
     * Creates a SSLSocketFactory that enforces TLS 1.2 and applies NIAP certificate validation.
     */
    private fun createTrustManager(
        options: TrustAnchorOptions,
        trustAnchors: Map<String, java.io.InputStream>? = null
    ): X509TrustManager {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        
        return when (options) {
            TrustAnchorOptions.SYSTEM_CA_ONLY -> {
                tmf.init(null as KeyStore?)
                tmf.trustManagers.first { it is X509TrustManager } as X509TrustManager
            }
            TrustAnchorOptions.USER_CA_ONLY -> {
                val store = KeyStore.getInstance(KeyStore.getDefaultType())
                store.load(null, null)
                if (trustAnchors != null) {
                    val cf = java.security.cert.CertificateFactory.getInstance("X.509")
                    for ((alias, stream) in trustAnchors) {
                        val cert = cf.generateCertificate(stream)
                        store.setCertificateEntry(alias, cert)
                    }
                }
                tmf.init(store)
                tmf.trustManagers.first { it is X509TrustManager } as X509TrustManager
            }
            TrustAnchorOptions.BOTH_CA -> {
                tmf.init(null as KeyStore?)
                val systemTm = tmf.trustManagers.first { it is X509TrustManager } as X509TrustManager
                
                val store = KeyStore.getInstance(KeyStore.getDefaultType())
                store.load(null, null)
                if (trustAnchors != null) {
                    val cf = java.security.cert.CertificateFactory.getInstance("X.509")
                    for ((alias, stream) in trustAnchors) {
                        val cert = cf.generateCertificate(stream)
                        store.setCertificateEntry(alias, cert)
                    }
                }
                val userTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                userTmf.init(store)
                val userTm = userTmf.trustManagers.first { it is X509TrustManager } as X509TrustManager
                
                CombinedTrustManager(systemTm, userTm)
            }
        }
    }

    fun createSSLSocketFactory(): SSLSocketFactory {
        val trustManager = createTrustManager(trustAnchorPolicy)
        return createSSLSocketFactory(trustManager)
    }

    fun createSSLSocketFactory(
        trustAnchors: Map<String, java.io.InputStream>,
        options: TrustAnchorOptions = trustAnchorPolicy
    ): SSLSocketFactory {
        val trustManager = createTrustManager(options, trustAnchors)
        return createSSLSocketFactory(trustManager)
    }

    private fun createSSLSocketFactory(trustManager: X509TrustManager): SSLSocketFactory {
        val niapTrustManager = NiapX509TrustManager(trustManager, validator)
        
        val sslContext = if (enforceTls12) {
            SSLContext.getInstance("TLSv1.2")
        } else {
            SSLContext.getInstance("TLS")
        }
        sslContext.init(null, arrayOf(niapTrustManager), null)
        
        val baseFactory = sslContext.socketFactory
        val suiteNames = NiapTlsPolicy.suiteNamesForPolicy(allowedCipherSuites, enforceTls12)
        val protocols = NiapTlsPolicy.allowedProtocols(enforceTls12)
        
        return VerifiableSSLSocketFactory(
            delegate = baseFactory,
            allowedCipherSuites = suiteNames,
            requireExtendedMasterSecret = requireExtendedMasterSecret,
            enabledProtocols = protocols
        )
    }

    /**
     * Opens a HttpsURLConnection for the given URL and applies NIAP security settings.
     */
    fun openConnection(url: java.net.URL): javax.net.ssl.HttpsURLConnection {
        val connection = url.openConnection() as javax.net.ssl.HttpsURLConnection
        connection.sslSocketFactory = createSSLSocketFactory()
        return connection
    }    /**
     * Verifies the connection after it has been established.
     * Enforces hostname verification.
     */

    /**
     * Verifies the hostname against the SSL session.
     */
    fun checkHostname(hostname: String, session: SSLSession) {
        validator.checkHostname(hostname, session)
    }

    fun configureOkHttp(builder: OkHttpClient.Builder): OkHttpClient.Builder {
        val trustManager = createTrustManager(trustAnchorPolicy)
        return configureOkHttp(builder, trustManager)
    }

    fun configureOkHttp(
        builder: OkHttpClient.Builder,
        trustAnchors: Map<String, java.io.InputStream>,
        options: TrustAnchorOptions = trustAnchorPolicy
    ): OkHttpClient.Builder {
        val trustManager = createTrustManager(options, trustAnchors)
        return configureOkHttp(builder, trustManager)
    }

    private fun configureOkHttp(builder: OkHttpClient.Builder, trustManager: X509TrustManager): OkHttpClient.Builder {
        val niapTrustManager = NiapX509TrustManager(trustManager, validator)
        
        val sslContext = if (enforceTls12) {
            SSLContext.getInstance("TLSv1.2")
        } else {
            SSLContext.getInstance("TLS")
        }
        sslContext.init(null, arrayOf(niapTrustManager), null)

        val suiteNames = NiapTlsPolicy.suiteNamesForPolicy(allowedCipherSuites, enforceTls12)
        val protocols = NiapTlsPolicy.allowedProtocols(enforceTls12)
        
        val connectionSpecBuilder = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
        if (enforceTls12) {
            connectionSpecBuilder.tlsVersions(TlsVersion.TLS_1_2)
        } else {
            connectionSpecBuilder.tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
        }
        connectionSpecBuilder.cipherSuites(*suiteNames)
        
        val connectionSpec = connectionSpecBuilder.build()

        val socketFactory = VerifiableSSLSocketFactory(
            delegate = sslContext.socketFactory,
            allowedCipherSuites = suiteNames,
            requireExtendedMasterSecret = requireExtendedMasterSecret,
            enabledProtocols = protocols
        )
            
        return builder
            .sslSocketFactory(socketFactory, niapTrustManager)
            .connectionSpecs(listOf(connectionSpec))
    }

    internal class CombinedTrustManager(
        private val systemTm: X509TrustManager,
        private val customTm: X509TrustManager
    ) : javax.net.ssl.X509ExtendedTrustManager() {

        override fun checkClientTrusted(
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?
        ) {
            runWithFallback(
                primary = { customTm.checkClientTrusted(chain, authType) },
                fallback = { systemTm.checkClientTrusted(chain, authType) }
            )
        }

        override fun checkClientTrusted(
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?,
            socket: java.net.Socket?
        ) {
            runWithFallback(
                primary = { delegateClient(customTm, chain, authType, socket) },
                fallback = { delegateClient(systemTm, chain, authType, socket) }
            )
        }

        override fun checkClientTrusted(
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?,
            engine: javax.net.ssl.SSLEngine?
        ) {
            runWithFallback(
                primary = { delegateClient(customTm, chain, authType, engine) },
                fallback = { delegateClient(systemTm, chain, authType, engine) }
            )
        }

        override fun checkServerTrusted(
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?
        ) {
            runWithFallback(
                primary = { customTm.checkServerTrusted(chain, authType) },
                fallback = { systemTm.checkServerTrusted(chain, authType) }
            )
        }

        override fun checkServerTrusted(
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?,
            socket: java.net.Socket?
        ) {
            runWithFallback(
                primary = { delegateServer(customTm, chain, authType, socket) },
                fallback = { delegateServer(systemTm, chain, authType, socket) }
            )
        }

        override fun checkServerTrusted(
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?,
            engine: javax.net.ssl.SSLEngine?
        ) {
            runWithFallback(
                primary = { delegateServer(customTm, chain, authType, engine) },
                fallback = { delegateServer(systemTm, chain, authType, engine) }
            )
        }

        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> {
            return systemTm.acceptedIssuers + customTm.acceptedIssuers
        }

        private inline fun runWithFallback(primary: () -> Unit, fallback: () -> Unit) {
            try {
                primary()
            } catch (e: java.security.cert.CertificateException) {
                if (isTrustAnchorNotFound(e)) {
                    fallback()
                } else {
                    throw e
                }
            }
        }

        private fun delegateClient(
            tm: X509TrustManager,
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?,
            socket: java.net.Socket?
        ) {
            if (tm is javax.net.ssl.X509ExtendedTrustManager) {
                tm.checkClientTrusted(chain, authType, socket)
            } else {
                tm.checkClientTrusted(chain, authType)
            }
        }

        private fun delegateClient(
            tm: X509TrustManager,
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?,
            engine: javax.net.ssl.SSLEngine?
        ) {
            if (tm is javax.net.ssl.X509ExtendedTrustManager) {
                tm.checkClientTrusted(chain, authType, engine)
            } else {
                tm.checkClientTrusted(chain, authType)
            }
        }

        private fun delegateServer(
            tm: X509TrustManager,
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?,
            socket: java.net.Socket?
        ) {
            if (tm is javax.net.ssl.X509ExtendedTrustManager) {
                tm.checkServerTrusted(chain, authType, socket)
            } else {
                tm.checkServerTrusted(chain, authType)
            }
        }

        private fun delegateServer(
            tm: X509TrustManager,
            chain: Array<out java.security.cert.X509Certificate>?,
            authType: String?,
            engine: javax.net.ssl.SSLEngine?
        ) {
            if (tm is javax.net.ssl.X509ExtendedTrustManager) {
                tm.checkServerTrusted(chain, authType, engine)
            } else {
                tm.checkServerTrusted(chain, authType)
            }
        }

        companion object {
            internal fun isTrustAnchorNotFound(error: Throwable): Boolean {
                var sawAnchorNotFound = false
                var current: Throwable? = error
                var depth = 0
                while (current != null && depth < 16) {
                    when (current) {
                        is java.security.cert.CertificateExpiredException,
                        is java.security.cert.CertificateNotYetValidException,
                        is java.security.cert.CertificateRevokedException -> return false

                        is java.security.cert.CertPathValidatorException -> {
                            val reason = current.reason
                            if (reason == java.security.cert.PKIXReason.NO_TRUST_ANCHOR) {
                                sawAnchorNotFound = true
                            } else if (reason != java.security.cert.CertPathValidatorException.BasicReason.UNSPECIFIED) {
                                return false
                            }
                        }

                        is java.security.cert.CertPathBuilderException -> {
                            sawAnchorNotFound = true
                        }
                    }

                    val msg = current.message?.lowercase()
                    if (msg != null && (
                            msg.contains("trust anchor for certification path not found") ||
                                msg.contains("trust anchor not found") ||
                                msg.contains("unable to find valid certification path") ||
                                msg.contains("no trust anchor") ||
                                msg.contains("pkix path building failed")
                            )
                    ) {
                        sawAnchorNotFound = true
                    }

                    current = current.cause
                    depth++
                }
                return sawAnchorNotFound
            }
        }
    }
}
