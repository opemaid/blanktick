package com.blanktick.desktop.remediate

import com.blanktick.core.model.Finding

/**
 * Remediation: Blanktick fixing what it found, not only reporting it.
 *
 * ## What changed, and what did not
 *
 * Until 0.1.4 Blanktick changed nothing on the machine, and said so. That is no
 * longer true, and the places that said it have been rewritten rather than left
 * standing. What still holds:
 *
 * - **Nothing changes without an explicit act.** A person pressing a button,
 *   or an AI assistant calling `blanktick_fix_apply` *after the person turned
 *   on "Let AI assistants apply fixes"* (off by default). With that setting
 *   off, the MCP fix tools refuse before anything runs.
 * - **Admin changes always pass through Windows' own consent prompt.** The app
 *   never runs elevated and installs no service. A fix that needs
 *   administrator rights launches one elevated PowerShell for that fix, and
 *   Windows shows UAC. So even an AI-applied admin fix needs a human click;
 *   only per-user settings can change with nobody at the keyboard.
 * - **Every change is written down with what it replaced**, in
 *   `fixes.jsonl` beside the settings file, and can be undone from there.
 *   Where undo would mean storing a secret (a saved password), the fix says
 *   it cannot be undone *before* it runs.
 * - **The fix is not the proof.** A fix reports what the setting reads
 *   afterwards; the finding is only gone when the next scan does not see it.
 *
 * ## Why the scripts are files
 *
 * Each fix is a `.ps1` under `resources/remediate/`, not a Kotlin string. They
 * can be read as they are, `Blanktick --fix-scripts` prints them, and a test
 * parses every one with the real PowerShell parser. Values from a finding are
 * never spliced into the script text; they arrive as single-quoted literals in
 * a `$Target` header ([FixScripts.compose]).
 */
enum class Actor { USER, AI }

/** How a fix happens. */
enum class FixMode {
    /** Blanktick changes the setting itself. */
    AUTOMATIC,

    /** Blanktick opens the exact place the user must act; it changes nothing itself. */
    GUIDED
}

/**
 * What a fix is aimed at: the finding's identity, kept separate from [Finding] so
 * an undo can be rebuilt from the journal long after the finding is gone.
 */
data class Target(
    val ruleId: String,
    val subject: String,
    val evidence: Map<String, String>,
    val title: String
) {
    val key: String get() = if (subject.isEmpty()) ruleId else "$ruleId#$subject"

    companion object {
        fun of(f: Finding) = Target(f.ruleId, f.subjectId, f.evidence, f.title)
    }
}

/**
 * One remediation for one rule.
 *
 * @param subjects when non-null, the fix only applies to findings whose
 *   subjectId is in this set (DSK-NET-003 is both SMBv1 and LLMNR).
 * @param script resource name under `remediate/`; `<script>.apply.ps1` and,
 *   when [reversible], `<script>.undo.ps1`.
 * @param needsAdmin decided per target: a Run-key entry under HKCU needs no
 *   elevation, the same entry under HKLM does.
 * @param applies extra eligibility beyond rule + subject, checked against the
 *   evidence. Also the first line of defence against odd input: a fix that does
 *   not recognise its target declines rather than guesses.
 */
class Fix(
    val id: String,
    val ruleId: String,
    val title: String,
    val whatChanges: String,
    val subjects: Set<String>? = null,
    val sideEffects: String? = null,
    val mode: FixMode = FixMode.AUTOMATIC,
    val script: String = id,
    val needsAdmin: (Target) -> Boolean = { true },
    val reversible: Boolean = true,
    val notReversibleWhy: String? = null,
    val needsRestart: Boolean = false,
    val timeoutSeconds: Long = 120,
    val applies: (Target) -> Boolean = { true },
    /**
     * What the script's `after.*` read-back must say for the fix to count as
     * confirmed, e.g. `SMB1 -> 0`. Checked straight after the run, so the person
     * hears "confirmed" or "Windows didn't take it" in seconds rather than after
     * a full rescan. Empty when the read-back varies (several profiles, a policy
     * that may or may not exist); the rescan is then the only confirmation.
     */
    val verify: Map<String, String> = emptyMap()
) {
    init {
        require(id.matches(Regex("[a-z0-9-]+"))) { "fix id must be kebab-case: $id" }
        require(reversible || notReversibleWhy != null || mode == FixMode.GUIDED) {
            "irreversible fix $id must say why"
        }
    }

    fun matches(t: Target): Boolean =
        t.ruleId == ruleId && (subjects == null || t.subject in subjects) && runCatching { applies(t) }.getOrDefault(false)
}

enum class FixStatus {
    /** The script ran to its end. Not yet proof: the next scan is. */
    APPLIED,

    /** A guided fix opened the right page. Nothing was changed by Blanktick. */
    OPENED,

    /** A previously applied fix was reverted. */
    UNDONE,

    /** The script ran and stopped with an error; the message says where. */
    FAILED,

    /** The Windows consent prompt was declined. Nothing ran. */
    CANCELLED,

    /** Blanktick declined before running anything (AI not allowed, wrong platform, bad target). */
    REFUSED
}

data class FixResult(
    val status: FixStatus,
    val message: String,
    val fixId: String,
    val target: Target?,
    val before: Map<String, String> = emptyMap(),
    val after: Map<String, String> = emptyMap(),
    val notes: List<String> = emptyList(),
    val journalId: String? = null,
    /** true = the read-back matched, false = it did not, null = nothing to compare. */
    val verified: Boolean? = null
) {
    val changedSomething: Boolean get() = status == FixStatus.APPLIED || status == FixStatus.UNDONE
}
