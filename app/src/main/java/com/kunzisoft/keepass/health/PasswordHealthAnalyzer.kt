/*
 * Personal fork addition (DTIZZ/KeePassDX): on-device password health report,
 * similar to KeePassXC's Health Check. Nothing here touches the network.
 *
 * This file is part of KeePassDX and is licensed under the GPL v3 or later.
 */
package com.kunzisoft.keepass.health

import java.security.MessageDigest

/**
 * Minimal view of an entry needed for the report. [password] is only read
 * during [PasswordHealthAnalyzer.analyze] and is wiped afterwards by the caller.
 */
class HealthEntry<ID>(
    val id: ID,
    val title: String,
    val username: String,
    val password: CharArray,
    val expired: Boolean
)

enum class HealthIssue {
    WEAK, REUSED, EXPIRED
}

data class HealthReportItem<ID>(
    val id: ID,
    val title: String,
    val username: String,
    val issues: Set<HealthIssue>,
    /** Number of other entries sharing the same password (0 if not reused) */
    val reusedWith: Int
)

data class HealthReport<ID>(
    val entriesChecked: Int,
    val items: List<HealthReportItem<ID>>
) {
    fun count(issue: HealthIssue) = items.count { issue in it.issues }
}

object PasswordHealthAnalyzer {

    /**
     * @param isWeak returns true when a (non-empty) password is too easy to guess.
     */
    fun <ID> analyze(
        entries: List<HealthEntry<ID>>,
        isWeak: (CharArray) -> Boolean
    ): HealthReport<ID> {
        // Group by a hash of the password so equal passwords are found
        // without keeping extra plain-text copies around.
        val hashes = entries.map { entry ->
            if (entry.password.isEmpty()) null else sha256(entry.password)
        }
        val reuseCount = HashMap<String, Int>()
        hashes.filterNotNull().forEach { reuseCount[it] = (reuseCount[it] ?: 0) + 1 }

        val items = entries.mapIndexedNotNull { index, entry ->
            val issues = mutableSetOf<HealthIssue>()
            val hash = hashes[index]
            val sharedBy = hash?.let { reuseCount[it] } ?: 0
            if (entry.password.isNotEmpty() && isWeak(entry.password))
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
                reusedWith = if (sharedBy > 1) sharedBy - 1 else 0
            )
        }.sortedWith(
            compareByDescending<HealthReportItem<ID>> { it.issues.size }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.title }
        )
        return HealthReport(entries.size, items)
    }

    private fun sha256(password: CharArray): String {
        val bytes = String(password).toByteArray(Charsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        bytes.fill(0)
        return digest.joinToString("") { "%02x".format(it) }
    }
}
