package com.blanktick.core.rules

import com.blanktick.core.Snapshots
import com.blanktick.core.model.AntivirusPosture
import com.blanktick.core.model.DeviceSnapshot
import com.blanktick.core.model.Severity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** DSK-ASR-001, both polarities plus the two kinds of "no answer". */
class AsrRuleTest {

    private val rule = BaselineRules.StandardAsrRulesOff
    private val healthy = Snapshots.healthyDesktop()

    private fun with(asr: Set<String>?, product: String? = "Microsoft Defender Antivirus"): DeviceSnapshot {
        val d = healthy.desktop!!
        val av = (d.antivirusPosture ?: AntivirusPosture()).copy(asrBlockingRules = asr)
        return healthy.copy(desktop = d.copy(antivirusPosture = av, antivirusProduct = product))
    }

    @Test
    fun `fires LOW when none of the standard rules are on, naming what is missing`() {
        val f = assertIs<RuleOutcome.Fail>(rule.evaluate(with(emptySet()))).findings.single()
        assertEquals(Severity.LOW, f.severity)
        assertEquals(3, f.evidence["missing"]!!.split(',').size)
    }

    @Test
    fun `passes when all three are blocking`() {
        assertIs<RuleOutcome.Pass>(rule.evaluate(with(BaselineRules.STANDARD_ASR.keys)))
    }

    @Test
    fun `one missing still fires and names only that one`() {
        val two = BaselineRules.STANDARD_ASR.keys.take(2).toSet()
        val f = assertIs<RuleOutcome.Fail>(rule.evaluate(with(two))).findings.single()
        assertEquals(BaselineRules.STANDARD_ASR.keys.last(), f.evidence["missing"])
    }

    @Test
    fun `unreadable rule keys are not checkable, never off`() {
        assertIs<RuleOutcome.NotApplicable>(rule.evaluate(with(null)))
    }

    @Test
    fun `another antivirus in charge means it does not apply`() {
        val r = assertIs<RuleOutcome.DoesNotApply>(rule.evaluate(with(emptySet(), product = "Norton 360")))
        assertTrue(r.reason.contains("Norton 360"))
    }
}
