/*
 * Personal fork addition (DTIZZ/KeePassDX): password health report dialog.
 * Lists entries with weak, reused or expired passwords. Runs fully offline.
 *
 * This file is part of KeePassDX and is licensed under the GPL v3 or later.
 */
package com.kunzisoft.keepass.activities.dialogs

import android.app.Dialog
import android.graphics.Typeface
import android.os.Bundle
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
import com.kunzisoft.keepass.health.HealthEntry
import com.kunzisoft.keepass.health.HealthIssue
import com.kunzisoft.keepass.health.HealthReport
import com.kunzisoft.keepass.health.PasswordHealthAnalyzer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import me.gosimple.nbvcxz.Nbvcxz
import me.gosimple.nbvcxz.resources.ConfigurationBuilder
import java.util.Locale

class PasswordHealthDialogFragment : DatabaseDialogFragment() {

    interface Listener {
        fun onHealthReportEntrySelected(entryId: EntryId)
    }

    private var contentLayout: LinearLayout? = null
    private var analysisStarted = false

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
        return AlertDialog.Builder(context)
            .setTitle(R.string.password_health_title)
            .setView(ScrollView(context).apply { addView(layout) })
            .setPositiveButton(android.R.string.ok) { _, _ -> resetAppTimeout() }
            .create()
    }

    override fun onDatabaseRetrieved(database: ContextualDatabase) {
        super.onDatabaseRetrieved(database)
        if (analysisStarted || !database.loaded)
            return
        analysisStarted = true
        val entries = collectEntries(database)
        lifecycleScope.launch {
            val report = withContext(Dispatchers.Default) {
                try {
                    val nbvcxz = Nbvcxz(
                        ConfigurationBuilder()
                            .setLocale(Locale.getDefault())
                            .setMinimumEntropy(80.0)
                            .createConfiguration()
                    )
                    PasswordHealthAnalyzer.analyze(entries) { password ->
                        // Very long passwords are treated as strong, like the generator does
                        password.size <= MAX_PASSWORD_LENGTH &&
                                nbvcxz.estimate(String(password)).basicScore <= WEAK_SCORE
                    }
                } finally {
                    entries.forEach { it.password.fill('\u0000') }
                }
            }
            showReport(report)
        }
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
        if (report.items.isEmpty()) {
            layout.addView(bodyText(getString(R.string.password_health_all_good)).apply {
                setPadding(0, dp(12), 0, 0)
            })
            return
        }
        layout.addView(bodyText(getString(R.string.password_health_tap_hint)).apply {
            setPadding(0, dp(4), 0, dp(8))
            alpha = 0.7f
        })
        report.items.forEach { item ->
            val issues = item.issues.sorted().joinToString(" · ") { issue ->
                when (issue) {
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

    companion object {
        const val TAG = "PasswordHealthDialog"
        private const val MAX_PASSWORD_LENGTH = 128
        /** nbvcxz basic score 0-1 = "risky" / "very guessable" */
        private const val WEAK_SCORE = 1
    }
}
