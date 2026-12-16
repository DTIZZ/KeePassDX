/*
 * Personal fork addition (DTIZZ/KeePassDX): optional breached-password check
 * against Have I Been Pwned's Pwned Passwords range API (k-anonymity).
 *
 * Only the first 5 characters of each password's SHA-1 hash are sent. The
 * service returns every hash suffix starting with them, and the match is made
 * here on the phone, so neither the password nor its full hash leaves the device.
 * Requests ask for padded responses so their size doesn't hint at the prefix.
 * https://haveibeenpwned.com/API/v3#PwnedPasswords
 *
 * This file is part of KeePassDX and is licensed under the GPL v3 or later.
 */
package com.kunzisoft.keepass.health

import java.io.IOException
import java.net.URL
import javax.net.ssl.HttpsURLConnection

object PwnedPasswords {

    private const val RANGE_URL = "https://api.pwnedpasswords.com/range/"
    private const val PREFIX_LENGTH = 5
    private const val TIMEOUT_MS = 15_000
    private const val MAX_RESPONSE_CHARS = 2_000_000
    private val HASH_REGEX = Regex("^[0-9A-F]{40}$")
    private val PREFIX_REGEX = Regex("^[0-9A-F]{5}$")

    /**
     * Check SHA-1 hashes (upper-case hex). Each 5-character prefix is requested once.
     * @return hash -> times seen in breaches, only for hashes that were found.
     * @throws IOException if the service can't be reached.
     */
    fun check(
        sha1Hashes: Collection<String>,
        fetchRange: (prefix: String) -> String = ::fetchRange
    ): Map<String, Int> {
        val found = HashMap<String, Int>()
        sha1Hashes.map { it.uppercase() }
            .filter { HASH_REGEX.matches(it) }
            .groupBy { it.substring(0, PREFIX_LENGTH) }
            .forEach { (prefix, hashes) ->
                val counts = parseRange(fetchRange(prefix))
                hashes.forEach { hash ->
                    val count = counts[hash.substring(PREFIX_LENGTH)] ?: 0
                    if (count > 0)
                        found[hash] = count
                }
            }
        return found
    }

    /**
     * Parse a range response ("SUFFIX:COUNT" per line) into suffix -> count.
     * Padding lines have a count of 0 and are dropped.
     */
    fun parseRange(body: String): Map<String, Int> {
        val result = HashMap<String, Int>()
        body.lineSequence().forEach { line ->
            val separator = line.indexOf(':')
            if (separator <= 0) return@forEach
            val suffix = line.substring(0, separator).trim().uppercase()
            val count = line.substring(separator + 1).trim().toIntOrNull() ?: 0
            if (count > 0 && suffix.length == 40 - PREFIX_LENGTH)
                result[suffix] = count
        }
        return result
    }

    @Throws(IOException::class)
    private fun fetchRange(prefix: String): String {
        require(PREFIX_REGEX.matches(prefix)) { "Invalid hash prefix" }
        val connection = URL(RANGE_URL + prefix).openConnection() as HttpsURLConnection
        try {
            connection.requestMethod = "GET"
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            connection.useCaches = false
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("Add-Padding", "true")
            connection.setRequestProperty("User-Agent", "KeePassDX-personal")
            val code = connection.responseCode
            if (code != HttpsURLConnection.HTTP_OK)
                throw IOException("Pwned Passwords returned HTTP $code")
            connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                val text = StringBuilder()
                val buffer = CharArray(8192)
                while (true) {
                    val read = reader.read(buffer)
                    if (read < 0) break
                    text.append(buffer, 0, read)
                    if (text.length > MAX_RESPONSE_CHARS)
                        throw IOException("Pwned Passwords response too large")
                }
                return text.toString()
            }
        } finally {
            connection.disconnect()
        }
    }
}
