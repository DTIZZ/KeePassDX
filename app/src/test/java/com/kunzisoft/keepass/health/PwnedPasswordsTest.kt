package com.kunzisoft.keepass.health

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PwnedPasswordsTest {

    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    private val passwordHash = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"

    @Test
    fun sha1MatchesHaveIBeenPwnedFormat() {
        assertEquals(passwordHash, PasswordHealthAnalyzer.sha1Hex("password".toCharArray()))
    }

    @Test
    fun onlyThePrefixIsSentAndMatchIsLocal() {
        val requested = mutableListOf<String>()
        val result = PwnedPasswords.check(listOf(passwordHash)) { prefix ->
            requested.add(prefix)
            // Real suffix, a padding line (count 0) and an unrelated suffix
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n" +
                "0000000000000000000000000000000000A:0\r\n" +
                "011053FD0102E94D6AE2F8B83D76FAF94F6:1\r\n"
        }
        assertEquals(listOf("5BAA6"), requested)
        assertEquals(9545824, result[passwordHash])
        assertEquals(1, result.size)
    }

    @Test
    fun samePrefixIsRequestedOnce() {
        val other = "5BAA6" + "0".repeat(35)
        val requested = mutableListOf<String>()
        val result = PwnedPasswords.check(listOf(passwordHash, other, passwordHash)) { prefix ->
            requested.add(prefix)
            ""
        }
        assertEquals(listOf("5BAA6"), requested)
        assertTrue(result.isEmpty())
    }

    @Test
    fun paddingAndMalformedLinesAreIgnored() {
        val parsed = PwnedPasswords.parseRange(
            "ABC:5\nnot a line\n0000000000000000000000000000000000A:0\n" +
                "1E4C9B93F3F0682250B6CF8331B7EE68FD8:12"
        )
        assertEquals(mapOf("1E4C9B93F3F0682250B6CF8331B7EE68FD8" to 12), parsed)
    }

    @Test
    fun breachedEntriesAreListedFirst() {
        val analyzed = PasswordHealthAnalyzer.prepare(
            listOf(
                HealthEntry(1, "Alpha", "a", "abc".toCharArray(), expired = true),
                HealthEntry(2, "Zulu", "z", "password".toCharArray(), expired = false)
            )
        ) { it.size < 8 }
        val report = PasswordHealthAnalyzer.report(analyzed, mapOf(passwordHash to 42))
        assertTrue(report.breachChecked)
        assertEquals(2, report.items.first().id)
        assertEquals(42, report.items.first().breachCount)
        assertEquals(1, report.count(HealthIssue.BREACHED))
    }
}
