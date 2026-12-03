package com.blanktick.desktop.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.blanktick.core.model.Finding
import com.blanktick.desktop.remediate.Fix
import com.blanktick.desktop.remediate.FixJournal
import com.blanktick.desktop.remediate.FixMode
import com.blanktick.desktop.remediate.FixResult
import com.blanktick.desktop.remediate.FixStatus
import com.blanktick.desktop.remediate.Target
import kotlinx.coroutines.flow.StateFlow
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/** What a fix control on a finding is doing right now. Keyed by finding key. */
sealed interface FixUiState {
    data class Running(val fixId: String) : FixUiState
    data class Done(val result: FixResult) : FixUiState
}

/**
 * The app's fix actions, provided once at the root so every screen that shows a
 * [FindingCard] gets the Fix control without threading state through each one.
 * Null in previews and screenshots: the card then renders exactly as before.
 */
interface FixActions {
    val fixStates: StateFlow<Map<String, FixUiState>>
    val fixLogVersion: StateFlow<Int>
    /** Log ids whose undo is running right now; their Undo button is replaced by "Undoing…". */
    val undoing: StateFlow<Set<String>>
    fun fixesFor(f: Finding): List<Fix>
    fun applyFix(f: Finding, fix: Fix)
    fun undoFix(entryId: String)

    /**
     * Hand a finding Blanktick cannot fix by itself to an AI assistant: copy a
     * ready-to-paste prompt and open the "Connect an assistant" screen.
     */
    fun askAssistant(prompt: String)

    /** Applies the chosen safe fixes together: one Windows prompt for all the admin ones. */
    fun applyAllSafe(items: List<Pair<Finding, Fix>>)
    val batchRunning: StateFlow<Boolean>
}

/** For each finding, the first fix that is safe to apply in a batch. */
fun safeFixes(actions: FixActions, findings: List<Finding>): List<Pair<Finding, Fix>> =
    findings.mapNotNull { f ->
        actions.fixesFor(f).firstOrNull { com.blanktick.desktop.remediate.Remediator.isSafeForBatch(it) }?.let { f to it }
    }

/**
 * "Fix everything safe": only fixes that are automatic, undoable, have no stated
 * side effect and need no restart. Two steps, like a single fix: the list of
 * exactly what will run comes first.
 */
@Composable
fun FixAllSafe(findings: List<Finding>) {
    val actions = LocalFixActions.current ?: return
    val items = remember(findings) { safeFixes(actions, findings) }
    if (items.size < 2) return
    val c = LocalBlanktickColors.current
    val running by actions.batchRunning.collectAsState()
    var confirming by remember { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        when {
            running -> Text("Applying ${items.size} fixes… Windows will ask once for administrator permission if any need it.",
                style = MaterialTheme.typography.bodyLarge, color = c.inkMuted)
            confirming -> {
                Text("These ${items.size} fixes are automatic, can each be undone, and have no known side effects:",
                    style = MaterialTheme.typography.bodyLarge, color = c.ink)
                items.forEach { (f, fix) ->
                    Text("• ${fix.title}  (${f.title})", style = MaterialTheme.typography.bodyMedium, color = c.inkMuted)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    PrimaryButton("Apply all ${items.size}") { confirming = false; actions.applyAllSafe(items) }
                    SecondaryButton("Cancel") { confirming = false }
                }
            }
            else -> SecondaryButton("Fix all ${items.size} safe problems") { confirming = true }
        }
    }
}

/**
 * The prompt for an assistant about one finding. It names the Blanktick tools so
 * a connected assistant looks at this machine rather than answering from
 * general knowledge, and asks for steps the person approves one at a time.
 */
fun assistantPrompt(f: Finding, failed: FixResult? = null): String = buildString {
    append("Blanktick, the security scanner on this computer, found this")
    append(if (failed != null) " and could not fix it:\n\n" else " and has no one-click fix for it:\n\n")
    append(f.title).append("  [").append(f.key).append("]\n")
    append(f.detail).append("\n\n")
    append("Blanktick's advice: ").append(f.remediation).append("\n")
    if (failed != null) {
        val fix = com.blanktick.desktop.remediate.FixCatalog.byId(failed.fixId)?.title ?: failed.fixId
        append("It tried \"").append(fix).append("\" and got: ").append(failed.message).append("\n")
    }
    append("\nUse the Blanktick tools (blanktick_scan, blanktick_facts, blanktick_fixes, blanktick_fix_preview) ")
    append("to look at this on my computer, then walk me through fixing it step by step. ")
    append("Before each step, tell me exactly what it changes and how to undo it.")
}

val LocalFixActions = staticCompositionLocalOf<FixActions?> { null }

/**
 * The Fix control under a finding's written remediation.
 *
 * Two steps on purpose: the first click only shows what will change, the side
 * effects and whether Windows will ask for admin; the change happens on the
 * second. A security tool that alters a setting on one click from a list of red
 * cards is a tool people learn to click through.
 */
@Composable
fun FixBar(finding: Finding) {
    val actions = LocalFixActions.current ?: return
    if (!finding.severity.isActionable) return
    val fixes = remember(finding.key) { actions.fixesFor(finding) }
    val c = LocalBlanktickColors.current
    if (fixes.isEmpty()) {
        Column(Modifier.fillMaxWidth().padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Hairline()
            Text(
                "Blanktick has no one-click fix for this. An AI assistant connected to Blanktick can " +
                    "look at it on this computer and walk you through it.",
                style = MaterialTheme.typography.bodyMedium, color = c.inkMuted
            )
            SecondaryButton("Get help from an AI assistant") { actions.askAssistant(assistantPrompt(finding)) }
        }
        return
    }
    val states by actions.fixStates.collectAsState()
    val state = states[finding.key]
    var confirming by remember(finding.key) { mutableStateOf<Fix?>(null) }
    val t = remember(finding.key) { Target.of(finding) }

    Column(Modifier.fillMaxWidth().padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Hairline()
        when {
            state is FixUiState.Running -> Text(
                "Applying… " + (if (fixes.firstOrNull { it.id == state.fixId }?.needsAdmin?.invoke(t) == true)
                    "Windows will ask for administrator permission." else ""),
                style = MaterialTheme.typography.bodyLarge, color = c.inkMuted
            )
            confirming != null -> {
                val f = confirming!!
                Text(f.title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold, color = c.ink)
                Text(f.whatChanges, style = MaterialTheme.typography.bodyLarge, color = c.inkMuted)
                f.sideEffects?.let { Text("Side effects: $it", style = MaterialTheme.typography.bodyLarge, color = c.medium) }
                if (f.mode == FixMode.AUTOMATIC) {
                    Text(
                        listOfNotNull(
                            if (f.needsAdmin(t)) "Needs administrator — Windows will ask." else "No administrator rights needed.",
                            if (f.reversible) "Can be undone from Recent fixes." else "Cannot be undone: ${f.notReversibleWhy}",
                            if (f.needsRestart) "Takes effect after a restart." else null
                        ).joinToString(" "),
                        style = MaterialTheme.typography.bodyMedium, color = c.inkMuted
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    PrimaryButton(if (f.mode == FixMode.GUIDED) "Open it" else "Apply fix") {
                        confirming = null
                        actions.applyFix(finding, f)
                    }
                    SecondaryButton("Cancel") { confirming = null }
                }
            }
            else -> {
                if (state is FixUiState.Done) {
                    FixResultLine(state.result)
                    if (state.result.status == FixStatus.FAILED || state.result.status == FixStatus.CANCELLED) {
                        SecondaryButton("Couldn't fix it here? Get help from an AI assistant") {
                            actions.askAssistant(assistantPrompt(finding, state.result))
                        }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    fixes.forEach { f ->
                        SecondaryButton(if (f.mode == FixMode.GUIDED) f.title else "Fix it: ${f.title}") { confirming = f }
                    }
                }
            }
        }
    }
}

@Composable
private fun FixResultLine(r: FixResult) {
    val c = LocalBlanktickColors.current
    val color = when {
        r.verified == false -> c.medium
        else -> when (r.status) {
        FixStatus.APPLIED, FixStatus.UNDONE, FixStatus.OPENED -> c.kelp
        FixStatus.CANCELLED -> c.inkMuted
        else -> c.high
        }
    }
    Text(r.message, style = MaterialTheme.typography.bodyLarge, color = color, fontWeight = FontWeight.SemiBold)
}

/**
 * The last fixes from the log, with Undo. Lives on the dashboard, not on the
 * finding, because a successful fix makes its finding disappear on the rescan —
 * and the Undo button with it, if that were the only place it lived.
 */
@Composable
fun RecentFixes(limit: Int = 6) {
    val actions = LocalFixActions.current ?: return
    val version by actions.fixLogVersion.collectAsState()
    val undoing by actions.undoing.collectAsState()
    val entries = remember(version) { FixJournal.all() }
    if (entries.isEmpty()) return
    val undone = remember(entries) { entries.mapNotNull { it.undoes }.toSet() }
    val c = LocalBlanktickColors.current
    val fmt = remember { DateTimeFormatter.ofPattern("d MMM HH:mm").withZone(ZoneId.systemDefault()) }

    Panel("Recent fixes") {
        entries.sortedByDescending { it.at }.take(limit).forEach { e ->
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    val fixTitle = com.blanktick.desktop.remediate.FixCatalog.byId(e.fixId)?.title ?: e.fixId
                    Text(
                        "$fixTitle — ${statusWord(e.status)}" + if (e.id in undone) " (since undone)" else "",
                        style = MaterialTheme.typography.bodyLarge, color = c.ink
                    )
                    Text(
                        "${fmt.format(Instant.ofEpochMilli(e.at))} · ${e.target.key} · by " +
                            (if (e.actor.name == "AI") "an AI assistant" else "you"),
                        style = MaterialTheme.typography.bodyMedium, color = c.inkFaint
                    )
                }
                if (e.id in undoing) {
                    Text("Undoing…", style = MaterialTheme.typography.bodyMedium, color = c.inkMuted)
                } else if (FixJournal.undoable(e)) {
                    SecondaryButton("Undo") { actions.undoFix(e.id) }
                }
            }
        }
        Text(
            "Every fix is logged with what it replaced in ${FixJournal.file().absolutePath}.",
            style = MaterialTheme.typography.bodyMedium, color = c.inkFaint
        )
    }
}

private fun statusWord(s: FixStatus) = when (s) {
    FixStatus.APPLIED -> "applied"
    FixStatus.OPENED -> "settings page opened"
    FixStatus.UNDONE -> "undo applied"
    FixStatus.FAILED -> "failed"
    FixStatus.CANCELLED -> "cancelled"
    FixStatus.REFUSED -> "refused"
}
