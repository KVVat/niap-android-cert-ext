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

package com.example.niap.strictbrowser

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.widget.ScrollView
import android.widget.TextView
import java.net.URL
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection

/**
 * Minimal OS-level Network Security Config test app (NO cert-lib dependency).
 *
 * Connects using standard platform {@link HttpsURLConnection} (Conscrypt + NSC) so that
 * {@code <security-profile name="android-strict-cert"/>} is exercised transparently by the OS.
 *
 * Launch via adb:
 *   adb shell am start -n com.example.niap.strictbrowser/.MainActivity \
 *       -e openurl https://localhost:9443/
 */
class MainActivity : Activity() {
    companion object {
        private const val TAG = "StrictBrowser"
    }

    private lateinit var outputView: TextView
    private val executor = Executors.newSingleThreadExecutor()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        outputView = TextView(this).apply {
            textSize = 14f
            setPadding(32, 32, 32, 32)
            text = "StrictBrowser (OS-level NSC test app, no cert-lib)\nWaiting for openurl intent..."
        }
        setContentView(ScrollView(this).apply { addView(outputView) })
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        if (intent != null) {
            setIntent(intent)
            handleIntent(intent)
        }
    }

    private fun handleIntent(intent: Intent) {
        val targetUrl = intent.getStringExtra("openurl") ?: return
        outputView.text = "Connecting to $targetUrl ..."
        executor.execute {
            runRequest(targetUrl)
        }
    }

    private fun runRequest(targetUrl: String) {
        var conn: HttpsURLConnection? = null
        try {
            val url = URL(targetUrl)
            conn = (url.openConnection() as HttpsURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 10_000
                instanceFollowRedirects = false
                requestMethod = "GET"
            }
            val code = conn.responseCode
            val protocol = try { conn.cipherSuite } catch (_: Exception) { "unknown" }
            val msg = "RESULT=SUCCESS status=$code cipher=$protocol url=$targetUrl"
            Log.i(TAG, msg)
            runOnUiThread { outputView.text = msg }
        } catch (e: Throwable) {
            val chain = buildErrorChain(e)
            val msg = "RESULT=FAIL error=$chain url=$targetUrl"
            Log.e(TAG, msg, e)
            runOnUiThread { outputView.text = msg }
        } finally {
            conn?.disconnect()
        }
    }

    private fun buildErrorChain(t: Throwable): String {
        val sb = StringBuilder()
        var cur: Throwable? = t
        var depth = 0
        while (cur != null && depth < 6) {
            if (depth > 0) sb.append(" <- ")
            sb.append(cur.javaClass.simpleName)
            val m = cur.message
            if (!m.isNullOrBlank()) {
                sb.append(": ").append(m.replace('\n', ' '))
            }
            cur = cur.cause
            depth++
        }
        return sb.toString()
    }
}
