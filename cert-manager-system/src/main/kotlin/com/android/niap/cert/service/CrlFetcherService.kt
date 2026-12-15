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

package com.android.niap.cert.service

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.Parcelable
import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.util.Date

/**
 * Dedicated out-of-band CRL fetcher service for the `android.security.net.config.crl.ICrlFetcher`
 * binder interface used by the patched Network Security Config in Conscrypt, decoupled from EST.
 *
 * The binder is implemented by hand instead of extending the AIDL-generated `ICrlFetcher.Stub`:
 * the Conscrypt APEX already ships `android.security.net.config.crl.ICrlFetcher` on the boot
 * class path, so an app-bundled copy of that class resolves to the platform class, whose members
 * are hidden API and are blocked for this app (NoSuchMethodError on `Stub.<init>`). The descriptor
 * and transaction layout below match the AIDL definition `ParcelFileDescriptor fetchCrl(String url)`.
 *
 * Validates that the downloaded payload parses as an X.509 CRL, enforces a 5 MiB size limit and
 * 5-second timeouts, caches per-URL until {@code nextUpdate}, and returns a read-only
 * {@link ParcelFileDescriptor} so the caller verifies signatures and revocation in its own process.
 */
class CrlFetcherService : Service() {
    companion object {
        private const val TAG = "CrlFetcherService"
        private const val CONNECT_TIMEOUT_MS = 5000
        private const val READ_TIMEOUT_MS = 5000
        private const val MAX_CRL_BYTES = 5 * 1024 * 1024 // 5 MiB

        /** Interface descriptor of `android.security.net.config.crl.ICrlFetcher`. */
        private const val DESCRIPTOR = "android.security.net.config.crl.ICrlFetcher"

        /** `fetchCrl` is the first (and only) method of the AIDL interface. */
        private const val TRANSACTION_FETCH_CRL = IBinder.FIRST_CALL_TRANSACTION
    }

    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            return when (code) {
                IBinder.INTERFACE_TRANSACTION -> {
                    reply?.writeString(DESCRIPTOR)
                    true
                }
                TRANSACTION_FETCH_CRL -> {
                    data.enforceInterface(DESCRIPTOR)
                    val result = fetchCrl(data.readString())
                    if (reply != null) {
                        reply.writeNoException()
                        if (result != null) {
                            reply.writeInt(1)
                            result.writeToParcel(reply, Parcelable.PARCELABLE_WRITE_RETURN_VALUE)
                        } else {
                            reply.writeInt(0)
                        }
                    }
                    true
                }
                else -> super.onTransact(code, data, reply, flags)
            }
        }
    }

    private fun fetchCrl(url: String?): ParcelFileDescriptor? {
        if (url.isNullOrBlank()) return null
        val lower = url.lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            Log.w(TAG, "Rejecting non-HTTP(S) CRL URL: $url")
            return null
        }
        return try {
            downloadAndCacheCrl(url)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to fetch CRL for $url: ${e.message}", e)
            null
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder

    private fun downloadAndCacheCrl(urlString: String): ParcelFileDescriptor? {
        val cacheDir = File(cacheDir, "crl_cache").apply { mkdirs() }
        val safeName = sha256Hex(urlString) + ".crl"
        val cachedFile = File(cacheDir, safeName)

        // Note: localhost/127.0.0.1 CRLs are not cached across test runs so lab tests
        // serving different CRLs at the same URL always get fresh responses.
        val parsedUrl = URL(urlString)
        val isLoopback = parsedUrl.host.equals("localhost", ignoreCase = true) ||
            parsedUrl.host == "127.0.0.1"

        if (!isLoopback && cachedFile.exists()) {
            val cachedCrl = loadCrl(cachedFile)
            if (cachedCrl != null && cachedCrl.nextUpdate != null && Date().before(cachedCrl.nextUpdate)) {
                Log.d(TAG, "Cache hit for CRL $urlString (valid until ${cachedCrl.nextUpdate})")
                return ParcelFileDescriptor.open(cachedFile, ParcelFileDescriptor.MODE_READ_ONLY)
            }
        }

        Log.d(TAG, "Downloading CRL from $urlString")
        val conn = parsedUrl.openConnection() as HttpURLConnection
        conn.connectTimeout = CONNECT_TIMEOUT_MS
        conn.readTimeout = READ_TIMEOUT_MS
        conn.instanceFollowRedirects = true
        val code = conn.responseCode
        if (code != HttpURLConnection.HTTP_OK) {
            Log.e(TAG, "HTTP $code fetching CRL from $urlString")
            return null
        }

        val tempFile = File.createTempFile("crl_", "_tmp", cacheDir)
        try {
            var total = 0
            val buf = ByteArray(8192)
            conn.inputStream.use { input ->
                FileOutputStream(tempFile).use { output ->
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > MAX_CRL_BYTES) {
                            Log.e(TAG, "CRL exceeds $MAX_CRL_BYTES bytes: $urlString")
                            tempFile.delete()
                            return null
                        }
                        output.write(buf, 0, n)
                    }
                }
            }
            val parsedCrl = loadCrl(tempFile)
            if (parsedCrl == null) {
                Log.e(TAG, "Downloaded payload is not a valid X.509 CRL: $urlString")
                tempFile.delete()
                return null
            }
            if (cachedFile.exists()) cachedFile.delete()
            if (!tempFile.renameTo(cachedFile)) {
                tempFile.copyTo(cachedFile, overwrite = true)
                tempFile.delete()
            }
            return ParcelFileDescriptor.open(cachedFile, ParcelFileDescriptor.MODE_READ_ONLY)
        } catch (e: Exception) {
            Log.e(TAG, "Error saving CRL from $urlString: ${e.message}", e)
            tempFile.delete()
            return null
        } finally {
            conn.disconnect()
        }
    }

    private fun loadCrl(file: File): X509CRL? = try {
        val cf = CertificateFactory.getInstance("X.509")
        file.inputStream().use { cf.generateCRL(it) as X509CRL }
    } catch (_: Exception) {
        null
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }
}
