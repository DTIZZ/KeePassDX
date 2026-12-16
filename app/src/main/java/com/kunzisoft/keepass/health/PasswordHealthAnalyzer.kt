/*
 * Personal fork addition (DTIZZ/KeePassDX): on-device password health report,
 * similar to KeePassXC's Health Check. Nothing here touches the network;
 * the optional breach check lives in [PwnedPasswords].
 *
 * This file is part of KeePassDX and is licensed under the GPL v3 or later.
 */
package com.kunzisoft.keepass.health

import java.security.MessageDigest

/**
 * Minimal view of an entry needed for the report. [password] is only read
 * during [PasswordHealthAnalyzer.prepare] and is wiped afterwards by the caller.
 */
class HealthEntry<ID>(
    val id: ID,
    val title: String,
    val username: String,
    val password: CharArray,
    val expired: Boolean
)

/**
 * An entry after its password has been examined. Holds no plain-text password,
 * only the SHA-1 hash (upper-case hex) used for reuse and breach checks.
 */
class AnalyzedEntry<ID>(
    val id: ID,
    val title: String,
    val username: String,
    val expired: Boolean,
    val weak: Boolean,
    val sha1: String?
)

enum class HealthIssue {
    BREACHED, WEAK, REUSED, EXPIRED
}

data class HealthReportItem<ID>(
    val id: ID,
    val title: String,
    val username: String,
    val issues: Set<HealthIssue>,
    /** Number of other entries sharing the same password (0 if not reused) */
    val reusedWith: Int,
    /** Times the password appears in known breaches (0 if not found or not checked) */
    val breachCount: Int
)

data class HealthReport<ID>(
    val entriesChecked: Int,
    val items: List<HealthReportItem<ID>>,
    val breachChecked: Boolean
) {
    fun count(issue: HealthIssue) = items.count { issue in it.issues }
}

object PasswordHealthAnalyzer {

    /**
     * Examine every password once. Run off the main thread.
     * @param isWeak returns true when a (non-empty) password is too easy to guess.
     */
    fun <ID> prepare(
        entries: List<HealthEntry<ID>>,
        isWeak: (CharArray) -> Boolean
    ): List<AnalyzedEntry<ID>> = entries.map { entry ->
        val hasPassword = entry.password.isNotEmpty()
        AnalyzedEntry(
            id = entry.id,
            title = entry.title,
            username = entry.username,
            expired = entry.expired,
            weak = hasPassword && isWeak(entry.password),
            sha1 = if (hasPassword) sha1Hex(entry.password) else null
        )
    }

    /**
     * Build the report.
     * @param breachCounts SHA-1 hash -> times seen in breaches, from [PwnedPasswords.check];
     * null when the online check hasn't been run.
     */
    fun <ID> report(
        analyzed: List<AnalyzedEntry<ID>>,
        breachCounts: Map<String, Int>? = null
    ): HealthReport<ID> {
        val reuseCount = HashMap<String, Int>()
        analyzed.mapNotNull { it.sha1 }.forEach { reuseCount[it] = (reuseCount[it] ?: 0) + 1 }

        val items = analyzed.mapNotNull { entry ->
            val issues = mutableSetOf<HealthIssue>()
            val sharedBy = entry.sha1?.let { reuseCount[it] } ?: 0
            val breaches = entry.sha1?.let { breachCounts?.get(it) } ?: 0
            if (breaches > 0)
                issues.add(HealthIssue.BREACHED)
            if (entry.weak)
                issues.add(HealthIssue.WEAK)
            if (sharedBy > 1)
                issues.add(HealthIssue.REUSED)
            if (entry.expired)
                issues.add(HealthIssue.EXPIRED)
            if (issues.isEmpty()) null
            else HealthReportItem(
                id = entry.id,
                title = entry.title,
                username = entry.username,
                issues = issues,
                reusedWith = if (sharedBy > 1) sharedBy - 1 else 0,
                breachCount = breaches
            )
        }.sortedWith(
            compareByDescending<HealthReportItem<ID>> { HealthIssue.BREACHED in it.issues }
                .thenByDescending { it.issues.size }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.title }
        )
        return HealthReport(analyzed.size, items, breachCounts != null)
    }

    fun <ID> analyze(
        entries: List<HealthEntry<ID>>,
        isWeak: (CharArray) -> Boolean
    ): HealthReport<ID> = report(prepare(entries, isWeak))

    /** Upper-case hex SHA-1, the format Have I Been Pwned uses. */
    fun sha1Hex(password: CharArray): String {
        val bytes = String(password).toByteArray(Charsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-1").digest(bytes)
        bytes.fill(0)
        return digest.joinToString("") { "%02X".format(it) }
    }
}
