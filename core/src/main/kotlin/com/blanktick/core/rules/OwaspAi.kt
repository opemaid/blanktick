package com.blanktick.core.rules

/**
 * Which OWASP AI risks each AI check addresses.
 *
 * Two lists, both 2026 editions, names copied from the official pages (read 2026-12-08):
 *  - OWASP Top 10 for LLM Applications 2026  https://genai.owasp.org/top-10-for-llm-applications-2026/
 *  - OWASP Top 10 for Agentic Applications 2026  https://genai.owasp.org/top-10-for-agentic-applications-2026/
 *
 * A mapping says which risk a check is evidence about, so someone who works to OWASP can
 * see where Blanktick covers them. It is not a claim that passing the check removes the
 * risk. A check with no honest match maps to nothing and says why, rather than being
 * forced into the nearest category.
 */
object OwaspAi {

    data class Risk(val id: String, val name: String) {
        override fun toString() = "$id $name"
    }

    // LLM Top 10, 2026 edition.
    val LLM01 = Risk("LLM01:2026", "Prompt Injection")
    val LLM02 = Risk("LLM02:2026", "Sensitive Information Disclosure")
    val LLM03 = Risk("LLM03:2026", "Excessive Agency")
    val LLM04 = Risk("LLM04:2026", "Supply Chain")
    val LLM05 = Risk("LLM05:2026", "Data and Model Poisoning")
    val LLM06 = Risk("LLM06:2026", "Unbounded Consumption")
    val LLM07 = Risk("LLM07:2026", "Misinformation")
    val LLM08 = Risk("LLM08:2026", "Hidden Context Exposure")
    val LLM09 = Risk("LLM09:2026", "Vector and Embedding Weaknesses")
    val LLM10 = Risk("LLM10:2026", "Improper Output Handling")

    // Agentic Top 10, 2026 edition.
    val ASI01 = Risk("ASI01", "Agent Goal Hijack")
    val ASI02 = Risk("ASI02", "Tool Misuse and Exploitation")
    val ASI03 = Risk("ASI03", "Identity and Privilege Abuse")
    val ASI04 = Risk("ASI04", "Agentic Supply Chain Vulnerabilities")
    val ASI05 = Risk("ASI05", "Unexpected Code Execution (RCE)")
    val ASI06 = Risk("ASI06", "Memory & Context Poisoning")
    val ASI07 = Risk("ASI07", "Insecure Inter-Agent Communication")
    val ASI08 = Risk("ASI08", "Cascading Failures")
    val ASI09 = Risk("ASI09", "Human-Agent Trust Exploitation")
    val ASI10 = Risk("ASI10", "Rogue Agents")

    private val map: Map<String, List<Risk>> = mapOf(
        // An open model server: anyone on the network can run it (cost, abuse) and read what it holds.
        "DSK-AI-001" to listOf(LLM06, LLM02, ASI03),
        // A model allowed to run commands.
        "DSK-AI-002" to listOf(LLM03, ASI02, ASI05),
        // Keys in AI config files, readable by anything running as the user.
        "DSK-AI-003" to listOf(LLM02, ASI03),
        // Recall: a searchable store of everything on screen.
        "DSK-AI-004" to listOf(LLM02),
        // Tools fetched from the internet at launch.
        "DSK-AI-005" to listOf(LLM04, ASI04, ASI05),
        // Outside content that can steer an assistant holding your permissions.
        "DSK-AI-006" to listOf(LLM01, ASI01, ASI02, ASI03),
        // A guard that records prompt injection but lets it through.
        "DSK-AI-007" to listOf(LLM01, LLM03, ASI01),
        // DSK-AI-008 (security log edited) is deliberately absent: it is about the evidence
        // of attacks, which no OWASP AI category covers.
        // What the guard blocks: injection, cross-user actions, prompt extraction, floods, leaks.
        "DSK-AI-009" to listOf(LLM01, LLM02, LLM06, LLM08, ASI01, ASI03),
        "DSK-AI-010" to listOf(LLM04, LLM05, ASI04, ASI05),
        "DSK-AI-011" to listOf(LLM04, ASI02, ASI04),
        "DSK-AI-012" to listOf(LLM02, ASI03),
        "DSK-AI-013" to listOf(LLM01, ASI01)
    )

    /** Checks that are AI checks but have no honest OWASP match, with the reason. */
    val unmapped: Map<String, String> = mapOf(
        "DSK-AI-008" to "Protects the evidence of attacks (log integrity); no OWASP AI category covers it."
    )

    fun forRule(ruleId: String): List<Risk> = map[ruleId].orEmpty()

    fun label(ruleId: String): String? =
        forRule(ruleId).takeIf { it.isNotEmpty() }?.joinToString(" · ") { it.toString() }
}
