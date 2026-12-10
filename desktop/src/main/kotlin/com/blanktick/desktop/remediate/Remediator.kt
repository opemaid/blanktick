package com.blanktick.desktop.remediate

import com.blanktick.core.model.Finding
import com.blanktick.desktop.Settings
import java.io.File

/**
 * The one entry point for changing the machine. The GUI and the MCP server both
 * come through here, so the AI gate and the journal cannot be skipped by one of
 * them.
 */
object Remediator {

    private val isWindows: Boolean =
        System.getProperty("os.name").orEmpty().lowercase().contains("win")

    const val AI_DISABLED_MESSAGE =
        "Blanktick did not change anything. Applying fixes from an AI assistant is switched off. " +
            "The person at this computer can turn it on in Blanktick > Settings > Fixes " +
            "(\"Let AI assistants apply fixes\"), or apply this fix themselves from the finding " +
            "in the Blanktick window. Until then, describe the fix to them instead."

    /** Fixes available for this finding on this platform, automatic ones first. */
    fun fixesFor(f: Finding): List<Fix> = fixesFor(Target.of(f))

    fun fixesFor(t: Target): List<Fix> =
        if (!isWindows) emptyList()
        else FixCatalog.all.filter { it.matches(t) }.sortedBy { it.mode.ordinal }

    /** The exact script that would run, for review. Runs nothing. */
    fun preview(fix: Fix, t: Target): String =
        if (fix.mode == FixMode.GUIDED || !fix.reversible) FixScripts.applyScript(fix, t)
        else FixScripts.applyScript(fix, t) + "\r\n# ---- undo script (run only if you choose Undo) ----\r\n" +
            (FixScripts.resource("${fix.script}.undo.ps1") ?: "")

    /**
     * One fix at a time. Undo checks "still undoable?" and then logs the undo;
     * two undos of the same entry run together (a double click, the GUI and an
     * assistant at once) both passed the check before either logged, and both
     * ran. Found in the live log: two UNDONE entries for one fix, 4 s apart.
     * Serialising apply and undo makes check-run-log one step. It also stops
     * two elevated fixes racing on the same setting.
     */
    @Synchronized
    fun apply(
        fix: Fix,
        t: Target,
        actor: Actor,
        settings: Settings = Settings.load(),
        journal: File = FixJournal.file(),
        runner: (String, Boolean, Long) -> FixRunner.Run = FixRunner::run,
        approver: (Fix, Target, Boolean) -> AiApproval.Answer = { f, tt, u -> AiApproval.ask(f, tt, u) }
    ): FixResult =
        FixLock.hold(journal) { applyLocked(fix, t, actor, settings, journal, runner, approver) }

    private fun applyLocked(
        fix: Fix,
        t: Target,
        actor: Actor,
        settings: Settings,
        journal: File,
        runner: (String, Boolean, Long) -> FixRunner.Run,
        approver: (Fix, Target, Boolean) -> AiApproval.Answer
    ): FixResult {
        if (actor == Actor.AI && fix.mode == FixMode.AUTOMATIC && !settings.allowAiFixes) {
            return FixResult(FixStatus.REFUSED, AI_DISABLED_MESSAGE, fix.id, t)
        }
        if (!isWindows) return FixResult(FixStatus.REFUSED, "Fixes are only available on Windows.", fix.id, t)
        if (!fix.matches(t)) {
            return FixResult(FixStatus.REFUSED, "Fix ${fix.id} does not apply to ${t.key}.", fix.id, t)
        }

        val script = try {
            FixScripts.applyScript(fix, t)
        } catch (e: IllegalArgumentException) {
            return FixResult(FixStatus.REFUSED, "Refused: ${e.message}", fix.id, t)
        }

        val elevated = fix.mode == FixMode.AUTOMATIC && fix.needsAdmin(t)
        if (actor == Actor.AI && elevated) approvalRefusal(approver(fix, t, false), fix, t)?.let { return it }
        val run = runner(script, elevated, fix.timeoutSeconds)
        val result = verify(fix, interpret(fix, t, run, success = if (fix.mode == FixMode.GUIDED) FixStatus.OPENED else FixStatus.APPLIED))

        // Guided fixes changed nothing, so there is nothing to undo or to record
        // beyond the fact that a page was opened; they are still journalled so
        // the log answers "what did the assistant do on my machine".
        if (result.status == FixStatus.CANCELLED || result.status == FixStatus.REFUSED) return result
        val entry = FixJournal.append(fix.id, t, actor, result.status, result.message, result.before, result.after, at = journal)
        return result.copy(journalId = entry.id)
    }

    /** Automatic, undoable, no stated side effect, no restart: safe to apply as a group. */
    fun isSafeForBatch(fix: Fix): Boolean =
        fix.mode == FixMode.AUTOMATIC && fix.reversible && fix.sideEffects == null && !fix.needsRestart

    /**
     * Applies several fixes the person chose together, with one UAC prompt for all
     * the admin ones instead of one each.
     *
     * Each fix is still its own composed script (own `$Target`, own `$Before`, own
     * try/catch) run in its own scope, its output fenced by a marker line, and its
     * own journal entry and undo. Per-user fixes run unelevated in a second batch:
     * an elevated PowerShell can belong to a different admin account, whose HKCU
     * is not the person's. Only the person in the app uses this; an assistant
     * applies fixes one at a time.
     */
    @Synchronized
    fun applyBatch(
        items: List<Pair<Fix, Target>>,
        settings: Settings = Settings.load(),
        journal: File = FixJournal.file(),
        runner: (String, Boolean, Long) -> FixRunner.Run = FixRunner::run
    ): List<FixResult> = FixLock.hold(journal) {
        if (!isWindows) return@hold items.map { (f, t) -> FixResult(FixStatus.REFUSED, "Fixes are only available on Windows.", f.id, t) }
        val results = mutableListOf<FixResult>()
        val runnable = mutableListOf<Triple<Fix, Target, String>>()
        for ((f, t) in items) {
            when {
                !isSafeForBatch(f) -> results += FixResult(FixStatus.REFUSED, "${f.title} is not one to apply in a batch; use its own Fix button.", f.id, t)
                !f.matches(t) -> results += FixResult(FixStatus.REFUSED, "Fix ${f.id} does not apply to ${t.key}.", f.id, t)
                else -> try {
                    runnable += Triple(f, t, FixScripts.applyScript(f, t))
                } catch (e: IllegalArgumentException) {
                    results += FixResult(FixStatus.REFUSED, "Refused: ${e.message}", f.id, t)
                }
            }
        }
        for (elevated in listOf(false, true)) {
            val group = runnable.filter { (f, t, _) -> f.needsAdmin(t) == elevated }
            if (group.isEmpty()) continue
            val script = buildString {
                group.forEachIndexed { i, (_, _, body) ->
                    append("Write-Output '@@fix=").append(i).append("'\r\n")
                    append("& {\r\n").append(body).append("}\r\n")
                }
            }
            val run = runner(script, elevated, group.sumOf { it.first.timeoutSeconds })
            val chunks = splitBatch(run.lines, group.size)
            group.forEachIndexed { i, (f, t, _) ->
                val r = verify(f, interpret(f, t, run.copy(lines = chunks[i]), success = FixStatus.APPLIED))
                results += if (r.status == FixStatus.CANCELLED || r.status == FixStatus.REFUSED) r
                else r.copy(journalId = FixJournal.append(f.id, t, Actor.USER, r.status, r.message, r.before, r.after, at = journal).id)
            }
        }
        results
    }

    internal fun splitBatch(lines: List<String>, n: Int): List<List<String>> {
        val out = List(n) { mutableListOf<String>() }
        var cur = -1
        for (raw in lines) {
            val l = raw.trim().removePrefix("\uFEFF")
            if (l.startsWith("@@fix=")) { cur = l.removePrefix("@@fix=").toIntOrNull()?.takeIf { it in 0 until n } ?: -1; continue }
            if (cur >= 0) out[cur] += l
        }
        return out
    }

    @Synchronized
    fun undo(
        entryId: String,
        actor: Actor,
        settings: Settings = Settings.load(),
        journal: File = FixJournal.file(),
        runner: (String, Boolean, Long) -> FixRunner.Run = FixRunner::run,
        approver: (Fix, Target, Boolean) -> AiApproval.Answer = { f, tt, u -> AiApproval.ask(f, tt, u) }
    ): FixResult =
        FixLock.hold(journal) { undoLocked(entryId, actor, settings, journal, runner, approver) }

    private fun undoLocked(
        entryId: String,
        actor: Actor,
        settings: Settings,
        journal: File,
        runner: (String, Boolean, Long) -> FixRunner.Run,
        approver: (Fix, Target, Boolean) -> AiApproval.Answer
    ): FixResult {
        val entry = FixJournal.find(entryId, journal)
            ?: return FixResult(FixStatus.REFUSED, "No fix with id $entryId in the log.", "", null)
        val fix = FixCatalog.byId(entry.fixId)
            ?: return FixResult(FixStatus.REFUSED, "This version of Blanktick no longer knows fix ${entry.fixId}.", entry.fixId, entry.target)
        if (actor == Actor.AI && !settings.allowAiFixes) {
            return FixResult(FixStatus.REFUSED, AI_DISABLED_MESSAGE, fix.id, entry.target)
        }
        if (!fix.reversible) {
            return FixResult(FixStatus.REFUSED, "${fix.title} cannot be undone: ${fix.notReversibleWhy}", fix.id, entry.target)
        }
        if (!FixJournal.undoable(entry, journal)) {
            return FixResult(FixStatus.REFUSED, "Entry $entryId is not an applied fix that is still in place.", fix.id, entry.target)
        }

        val script = try {
            FixScripts.undoScript(fix, entry.target, entry.before)
        } catch (e: IllegalArgumentException) {
            return FixResult(FixStatus.REFUSED, "Refused: ${e.message}", fix.id, entry.target)
        }
        if (actor == Actor.AI && fix.needsAdmin(entry.target)) {
            approvalRefusal(approver(fix, entry.target, true), fix, entry.target)?.let { return it }
        }
        val run = runner(script, fix.needsAdmin(entry.target), fix.timeoutSeconds)
        val result = interpret(fix, entry.target, run, success = FixStatus.UNDONE)
        if (result.status == FixStatus.CANCELLED) return result
        val logged = FixJournal.append(
            fix.id, entry.target, actor, result.status, result.message,
            result.before, result.after, undoes = if (result.status == FixStatus.UNDONE) entry.id else null, at = journal
        )
        return result.copy(journalId = logged.id)
    }

    /**
     * Compares the script's read-back with what the fix promised. A mismatch keeps
     * the status APPLIED (the script did run, and its before-values are needed for
     * undo) but says plainly that Windows did not take the change.
     */
    internal fun verify(fix: Fix, r: FixResult): FixResult {
        if (r.status != FixStatus.APPLIED || fix.verify.isEmpty()) return r
        val wrong = fix.verify.filter { (k, v) -> !r.after[k].equals(v, ignoreCase = true) }
        return if (wrong.isEmpty()) {
            r.copy(verified = true, message = "Confirmed: " + r.message.removePrefix("Done: "))
        } else {
            r.copy(
                verified = false,
                message = "Ran, but Windows did not take the change: " +
                    wrong.entries.joinToString("; ") { (k, v) -> "$k reads ${r.after[k] ?: "nothing"}, expected $v" } +
                    ". A policy, Tamper Protection or another security product may be in control. " +
                    "Nothing else was changed; Undo restores what was there."
            )
        }
    }

    /** null when approved; otherwise the result to return without running anything. */
    private fun approvalRefusal(a: AiApproval.Answer, fix: Fix, t: Target): FixResult? = when (a) {
        AiApproval.Answer.APPROVED -> null
        AiApproval.Answer.DECLINED -> FixResult(FixStatus.CANCELLED,
            "The person at this computer declined it in Blanktick's approval window. Nothing was changed.", fix.id, t)
        AiApproval.Answer.TIMED_OUT -> FixResult(FixStatus.CANCELLED,
            "Nobody answered Blanktick's approval window within two minutes, so nothing was changed. " +
                "Ask the user to be at the screen, then try again.", fix.id, t)
        AiApproval.Answer.NO_DISPLAY -> FixResult(FixStatus.REFUSED,
            "This fix needs administrator rights and there is no screen to ask the user on. Nothing was changed.", fix.id, t)
    }

    private fun interpret(fix: Fix, t: Target, run: FixRunner.Run, success: FixStatus): FixResult {
        if (run.cancelled) {
            return FixResult(
                FixStatus.CANCELLED,
                "The Windows administrator prompt was declined or went unanswered, so nothing was changed. " +
                    "If no prompt appeared on screen, look for a flashing shield icon in the taskbar: Windows " +
                    "shows prompts from background apps (such as an AI assistant's connection to Blanktick) " +
                    "there instead, and gives up after about two minutes.",
                fix.id, t
            )
        }
        if (run.tampered) {
            return FixResult(
                FixStatus.FAILED,
                "Refused to run: the fix script was modified on disk between Blanktick writing it and " +
                    "Windows running it. Nothing ran. Something on this computer is interfering with " +
                    "Blanktick — run a full scan.",
                fix.id, t
            )
        }
        val out = FixScripts.parse(run.lines)
        return when {
            out.result == "ok" -> FixResult(
                success,
                buildString {
                    append(
                        when (success) {
                            FixStatus.OPENED -> "Opened. Blanktick changed nothing; the change is yours to make there."
                            FixStatus.UNDONE -> "Undone: ${fix.title} has been reverted to what it was before."
                            else -> "Done: ${fix.title}." +
                                (if (fix.needsRestart) " Takes effect after a restart." else "") +
                                " Run a scan to confirm the finding is gone."
                        }
                    )
                    if (out.notes.isNotEmpty()) append(" ").append(out.notes.joinToString(" "))
                },
                fix.id, t, out.before, out.after, out.notes
            )
            out.result == "error" -> FixResult(
                FixStatus.FAILED,
                "Stopped: " + (out.error ?: "the script reported an error") +
                    (if (out.before.isNotEmpty()) " (some settings may have changed; see the log)" else ""),
                fix.id, t, out.before, out.after, out.notes
            )
            else -> FixResult(FixStatus.FAILED, run.failure ?: "The fix produced no result.", fix.id, t, out.before, out.after, out.notes)
        }
    }
}
