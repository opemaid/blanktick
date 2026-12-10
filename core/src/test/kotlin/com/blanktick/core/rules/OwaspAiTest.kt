package com.blanktick.core.rules

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class OwaspAiTest {

    private val aiRules = AiSecurityRules.ALL.map { it.id }

    @Test
    fun `every AI check is mapped to OWASP or says why it is not`() {
        val missing = aiRules.filter { OwaspAi.forRule(it).isEmpty() && it !in OwaspAi.unmapped }
        assertTrue(missing.isEmpty(), "AI checks with no OWASP mapping and no stated reason: $missing")
    }

    @Test
    fun `a check is either mapped or explained, never both`() {
        val both = OwaspAi.unmapped.keys.filter { OwaspAi.forRule(it).isNotEmpty() }
        assertTrue(both.isEmpty(), "listed as unmapped but mapped anyway: $both")
        assertTrue(OwaspAi.unmapped.keys.all { it in aiRules }, "unmapped list names a check that does not exist")
    }

    @Test
    fun `only real 2026 OWASP ids are used`() {
        val llm = (1..10).map { "LLM%02d:2026".format(it) }.toSet()
        val asi = (1..10).map { "ASI%02d".format(it) }.toSet()
        val used = aiRules.flatMap { OwaspAi.forRule(it) }.map { it.id }.toSet()
        assertTrue((used - llm - asi).isEmpty(), "unknown OWASP ids: ${used - llm - asi}")
    }

    @Test
    fun `prompt injection checks point at LLM01 and agent goal hijack`() {
        assertEquals(listOf("LLM01:2026", "ASI01"), OwaspAi.forRule("DSK-AI-006").map { it.id }.take(2))
        assertTrue(OwaspAi.label("DSK-AI-007")!!.startsWith("LLM01:2026 Prompt Injection"))
        assertEquals(null, OwaspAi.label("DSK-AI-008"))
    }
}
