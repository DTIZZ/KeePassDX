/*
 * Personal fork addition (DTIZZ/KeePassDX): password health report dialog.
 * Lists entries with weak, reused or expired passwords, checked on the device.
 * An optional "Check for breaches" button looks passwords up in Have I Been
 * Pwned using only the first 5 characters of each SHA-1 hash (see PwnedPasswords).
 *
 * This file is part of KeePassDX and is licensed under the GPL v3 or later.
 */
package com.kunzisoft.keepass.activities.dialogs

import android.app.Dialog
import android.graphics.Typeface
import android.os.Bundle
import android.util.Log
import android.util.TypedValue
import android.view.View
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import com.kunzisoft.keepass.R
import com.kunzisoft.keepass.database.ContextualDatabase
import com.kunzisoft.keepass.database.element.Entry
import com.kunzisoft.keepass.database.element.EntryId
import com.kunzisoft.keepass.database.element.Group
import com.kunzisoft.keepass.health.AnalyzedEntry
import com.kunzisoft.keepass.health.HealthEntry
import com.kunzisoft.keepass.health.HealthIssue
import com.kunzisoft.keepass.health.HealthReport
import com.kunzisoft.keepass.health.PasswordHealthAnalyzer
import com.kunzisoft.keepass.health.PwnedPasswords
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import me.gosimple.nbvcxz.Nbvcxz
import me.gosimple.nbvcxz.resources.ConfigurationBuilder
import java.text.NumberFormat
import java.util.Locale

class PasswordHealthDialogFragment : DatabaseDialogFragment() {

    interface Listener {
        fun onHealthReportEntrySelected(entryId: EntryId)
    }

    private var contentLayout: LinearLayout? = null
    private var analysisStarted = false
    /** Examined entries: hashes only, no plain-text passwords. Kept in memory while open. */
    private var analyzedEntries: List<AnalyzedEntry<EntryId>>? = null
    private var breachCounts: Map<String, Int>? = null
    private var breachCheckRunning = false

    override fun onCreateDialog(savedInstanceState: Bundle?): Dialog {
        val context = requireContext()
        val padding = dp(20)
        val layout = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, dp(8), padding, dp(8))
            addView(ProgressBar(context))
            addView(bodyText(getString(R.string.password_health_checking)))
        }
        contentLayout = layout
        val dialog = AlertDialog.Builder(context)
            .setTitle(R.string.password_health_title)
            .setView(ScrollView(context).apply { addView(layout) })
            .setPositiveButton(android.R.string.ok) { _, _ -> resetAppTimeout() }
            // Click listener set on show so the dialog stays open
            .setNeutralButton(R.string.password_health_breach_button, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL)?.apply {
                isEnabled = analyzedEntries != null && breachCounts == null && !breachCheckRunning
                setOnClickListener {
                    resetAppTimeout()
                    startBreachCheck()
                }
            }
        }
        return dialog
    }

    override fun onDatabaseRetrieved(database: ContextualDatabase) {
        super.onDatabaseRetrieved(database)
        if (analysisStarted || !database.loaded)
            return
        analysisStarted = true
        val entries = collectEntries(database)
        lifecycleScope.launch {
            val analyzed = withContext(Dispatchers.Default) {
                try {
                    val nbvcxz = Nbvcxz(
                        ConfigurationBuilder()
                            .setLocale(Locale.getDefault())
                            .setMinimumEntropy(80.0)
                            .createConfiguration()
                    )
                    PasswordHealthAnalyzer.prepare(entries) { password ->
                        // Very long passwords are treated as strong, like the generator does
                        password.size <= MAX_PASSWORD_LENGTH &&
                                nbvcxz.estimate(String(password)).basicScore <= WEAK_SCORE
                    }
                } finally {
                    entries.forEach { it.password.fill('\u0000') }
                }
            }
            analyzedEntries = analyzed
            showReport(PasswordHealthAnalyzer.report(analyzed))
            updateBreachButton()
        }
    }

    private fun startBreachCheck() {
        val analyzed = analyzedEntries ?: return
        if (breachCheckRunning || breachCounts != null) return
        breachCheckRunning = true
        updateBreachButton()
        contentLayout?.addView(bodyText(getString(R.string.password_health_breach_checking)).apply {
            setPadding(0, dp(12), 0, 0)
            tag = STATUS_TAG
        })
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                try {
                    PwnedPasswords.check(analyzed.mapNotNull { it.sha1 })
                } catch (e: Exception) {
                    Log.w(TAG, "Breach check failed: ${e.javaClass.simpleName}")
                    null
                }
            }
            breachCheckRunning = false
            if (result != null) {
                breachCounts = result
                showReport(PasswordHealthAnalyzer.report(analyzed, result))
            } else {
                contentLayout?.findViewWithTag<View>(STATUS_TAG)?.let { contentLayout?.removeView(it) }
                contentLayout?.addView(bodyText(getString(R.string.password_health_breach_error)).apply {
                    setPadding(0, dp(12), 0, 0)
                })
            }
            updateBreachButton()
        }
    }

    private fun updateBreachButton() {
        (dialog as? AlertDialog)?.getButton(AlertDialog.BUTTON_NEUTRAL)?.isEnabled =
            analyzedEntries != null && breachCounts == null && !breachCheckRunning
    }

    /**
     * Walk every group except the recycle bin and the templates group.
     */
    private fun collectEntries(database: ContextualDatabase): List<HealthEntry<EntryId>> {
        val skippedGroups = listOfNotNull(database.recycleBin, database.templatesGroup)
        val result = mutableListOf<HealthEntry<EntryId>>()
        fun walk(group: Group) {
            if (skippedGroups.any { it == group })
                return
            group.getChildEntries().forEach { entry: Entry ->
                result.add(
                    HealthEntry(
                        id = entry.nodeId,
                        title = entry.getVisualTitle(),
                        username = entry.username,
                        password = entry.password.copyOf(),
                        expired = entry.isCurrentlyExpires
                    )
                )
            }
            group.getChildGroups().forEach { walk(it) }
        }
        database.rootGroup?.let { walk(it) }
        return result
    }

    private fun showReport(report: HealthReport<EntryId>) {
        val layout = contentLayout ?: return
        layout.removeAllViews()
        layout.addView(bodyText(getString(
            R.string.password_health_summary,
            report.entriesChecked,
            report.count(HealthIssue.WEAK),
            report.count(HealthIssue.REUSED),
            report.count(HealthIssue.EXPIRED)
        )))
        layout.addView(bodyText(
            if (report.breachChecked)
                getString(R.string.password_health_breach_summary, report.count(HealthIssue.BREACHED))
            else
                getString(R.string.password_health_breach_hint)
        ).apply {
            setPadding(0, dp(8), 0, 0)
            if (!report.breachChecked) {
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                alpha = 0.7f
            }
        })
        if (report.items.isEmpty()) {
            layout.addView(bodyText(getString(
                if (report.breachChecked) R.string.password_health_all_good_breach
                else R.string.password_health_all_good
            )).apply {
                setPadding(0, dp(12), 0, 0)
            })
            return
        }
        layout.addView(bodyText(getString(R.string.password_health_tap_hint)).apply {
            setPadding(0, dp(8), 0, dp(8))
            alpha = 0.7f
        })
        val numberFormat = NumberFormat.getIntegerInstance()
        report.items.forEach { item ->
            val issues = item.issues.sorted().joinToString(" · ") { issue ->
                when (issue) {
                    HealthIssue.BREACHED -> resources.getQuantityString(
                        R.plurals.password_health_breached, item.breachCount,
                        numberFormat.format(item.breachCount)
                    )
                    HealthIssue.WEAK -> getString(R.string.password_health_weak)
                    HealthIssue.REUSED -> resources.getQuantityString(
                        R.plurals.password_health_reused, item.reusedWith, item.reusedWith
                    )
                    HealthIssue.EXPIRED -> getString(R.string.password_health_expired)
                }
            }
            val subtitle = if (item.username.isBlank()) issues else "${item.username} — $issues"
            layout.addView(itemRow(item.title, subtitle) {
                resetAppTimeout()
                (activity as? Listener)?.onHealthReportEntrySelected(item.id)
                dismiss()
            })
        }
    }

    private fun itemRow(title: String, subtitle: String, onClick: () -> Unit): View {
        val context = requireContext()
        val background = TypedValue().also {
            context.theme.resolveAttribute(android.R.attr.selectableItemBackground, it, true)
        }
        return LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(8))
            setBackgroundResource(background.resourceId)
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
            addView(bodyText(title).apply { setTypeface(typeface, Typeface.BOLD) })
            addView(bodyText(subtitle).apply {
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                alpha = 0.75f
            })
        }
    }

    private fun bodyText(text: String) = TextView(requireContext()).apply {
        this.text = text
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics
        ).toInt()

    override fun onDestroyView() {
        contentLayout = null
        super.onDestroyView()
    }

    override fun onDestroy() {
        analyzedEntries = null
        breachCounts = null
        super.onDestroy()
    }

    companion object {
        const val TAG = "PasswordHealthDialog"
        private const val STATUS_TAG = "breach_status"
        private const val MAX_PASSWORD_LENGTH = 128
        /** nbvcxz basic score 0-1 = "risky" / "very guessable" */
        private const val WEAK_SCORE = 1
    }
}
