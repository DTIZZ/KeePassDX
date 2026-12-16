package com.kunzisoft.keepass.health

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordHealthAnalyzerTest {

    private fun entry(id: Int, password: String, expired: Boolean = false) =
        HealthEntry(id, "Entry $id", "user$id", password.toCharArray(), expired)

    // Treat anything shorter than 8 characters as weak for these tests
    private val shortIsWeak: (CharArray) -> Boolean = { it.size < 8 }

    @Test
    fun findsReusedPasswords() {
        val report = PasswordHealthAnalyzer.analyze(
            listOf(
                entry(1, "correct-horse-battery"),
                entry(2, "correct-horse-battery"),
                entry(3, "correct-horse-battery"),
                entry(4, "unique-password-here")
            ), shortIsWeak
        )
        assertEquals(4, report.entriesChecked)
        assertEquals(3, report.count(HealthIssue.REUSED))
        report.items.forEach { assertEquals(2, it.reusedWith) }
        assertTrue(report.items.none { it.id == 4 })
    }

    @Test
    fun findsWeakAndExpiredAndCombinesIssues() {
        val report = PasswordHealthAnalyzer.analyze(
            listOf(
                entry(1, "abc", expired = true),
                entry(2, "long-enough-password", expired = true),
                entry(3, "short")
            ), shortIsWeak
        )
        assertEquals(2, report.count(HealthIssue.WEAK))
        assertEquals(2, report.count(HealthIssue.EXPIRED))
        // Entry with two issues is listed first
        assertEquals(1, report.items.first().id)
        assertEquals(setOf(HealthIssue.WEAK, HealthIssue.EXPIRED), report.items.first().issues)
    }

    @Test
    fun ignoresEmptyPasswords() {
        val report = PasswordHealthAnalyzer.analyze(
            listOf(entry(1, ""), entry(2, "")), shortIsWeak
        )
        assertEquals(0, report.items.size)
    }

    @Test
    fun reusedIsCaseSensitive() {
        val report = PasswordHealthAnalyzer.analyze(
            listOf(entry(1, "Password-Long-1"), entry(2, "password-long-1")), shortIsWeak
        )
        assertEquals(0, report.count(HealthIssue.REUSED))
    }
}
