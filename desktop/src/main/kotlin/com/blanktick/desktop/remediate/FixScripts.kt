package com.blanktick.desktop.remediate

/**
 * Loads fix scripts and assembles the exact text that runs.
 *
 * ## Values never touch the script text
 *
 * A subject id, a hosts entry or an autorun command came from the machine, and
 * on a compromised machine an attacker wrote it. None of it is ever spliced
 * into PowerShell. It is all handed over as single-quoted literals in a
 * `$Target` / `$Before` header, and the script body only ever reads those
 * variables. A single-quoted PowerShell string has exactly one escape — the
 * quote doubled — and that is the one thing [lit] does.
 *
 * PowerShell treats the typographic quotes ‘ ’ ‚ ‛ as single quotes too, so
 * a value containing ’ would end the literal early if only ' were doubled.
 * All five are doubled.
 */
object FixScripts {

    private val SINGLE_QUOTES = setOf('\'', '‘', '’', '‚', '‛')

    /** A PowerShell single-quoted literal for [s]. Rejects characters no setting legitimately holds. */
    fun lit(s: String): String {
        require(s.none { it == '\u0000' || it == '\r' || it == '\n' }) {
            "value contains a line break or NUL and will not be passed to a script"
        }
        val sb = StringBuilder(s.length + 2).append('\'')
        for (ch in s) {
            if (ch in SINGLE_QUOTES) sb.append(ch)
            sb.append(ch)
        }
        return sb.append('\'').toString()
    }

    private fun table(map: Map<String, String>): String =
        if (map.isEmpty()) "@{}"
        else map.entries.joinToString("; ", "@{ ", " }") { (k, v) -> "${lit(k)} = ${lit(v)}" }

    /** Raw resource text, or null when the fix has no such script. */
    fun resource(name: String): String? =
        FixScripts::class.java.getResource("/remediate/$name")?.readText(Charsets.UTF_8)

    val prelude: String by lazy {
        resource("_prelude.ps1") ?: error("remediate/_prelude.ps1 is missing from the build")
    }

    /**
     * The complete script for one run: header, shared helpers, the body inside a
     * try/catch that turns any terminating error into `result=error` lines.
     */
    fun compose(body: String, target: Target, before: Map<String, String> = emptyMap()): String = buildString {
        append("\$Target = @{ RuleId = ").append(lit(target.ruleId))
        append("; Subject = ").append(lit(target.subject))
        append("; Evidence = ").append(table(target.evidence)).append(" }\r\n")
        append("\$Before = ").append(table(before)).append("\r\n")
        append(prelude.trimEnd()).append("\r\n")
        append("try {\r\n")
        append(body.trimEnd()).append("\r\n")
        append("  Write-Output 'result=ok'\r\n")
        append("} catch {\r\n")
        append("  Write-Output 'result=error'\r\n")
        append("  Write-Output ('error=' + (\$_.Exception.Message -replace '[\\r\\n]+', ' '))\r\n")
        append("}\r\n")
    }

    fun applyScript(fix: Fix, target: Target): String {
        val body = resource("${fix.script}.apply.ps1") ?: error("no apply script for ${fix.id}")
        return compose(body, target)
    }

    fun undoScript(fix: Fix, target: Target, before: Map<String, String>): String {
        val body = resource("${fix.script}.undo.ps1") ?: error("no undo script for ${fix.id}")
        return compose(body, target, before)
    }

    /** Parsed `key=value` output of a fix run. */
    data class Output(
        val result: String?,
        val error: String?,
        val before: Map<String, String>,
        val after: Map<String, String>,
        val notes: List<String>
    )

    fun parse(lines: List<String>): Output {
        var result: String? = null
        var err: String? = null
        val before = linkedMapOf<String, String>()
        val after = linkedMapOf<String, String>()
        val notes = mutableListOf<String>()
        for (raw in lines) {
            val line = raw.trim().removePrefix("\uFEFF")
            val i = line.indexOf('=')
            if (i <= 0) continue
            val k = line.substring(0, i)
            val v = line.substring(i + 1)
            when {
                k == "result" -> result = v
                k == "error" -> err = v
                k == "note" -> notes += v
                k.startsWith("before.") -> before[k.removePrefix("before.")] = v
                k.startsWith("after.") -> after[k.removePrefix("after.")] = v
            }
        }
        return Output(result, err, before, after, notes)
    }
}
