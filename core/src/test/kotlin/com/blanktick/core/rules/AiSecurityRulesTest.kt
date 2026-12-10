package com.blanktick.core.rules

import com.blanktick.core.Snapshots
import com.blanktick.core.model.AiFacts
import com.blanktick.core.model.CredentialBearingFile
import com.blanktick.core.model.DeviceSnapshot
import com.blanktick.core.model.GuardedBot
import com.blanktick.core.model.UnsafeModelFile
import com.blanktick.core.model.ListeningPort
import com.blanktick.core.model.McpServer
import com.blanktick.core.model.Severity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The AI surface.
 *
 * These exist because two things arrived on ordinary machines recently and
 * nothing audits either: a local model server, which is an unauthenticated API
 * by default, and a tool configuration, which is a JSON file naming programs a
 * language model may run — and which appears in none of the thirteen startup
 * locations this app otherwise checks.
 */
class AiSecurityRulesTest {

    private fun withAi(ai: AiFacts): DeviceSnapshot {
        val base = Snapshots.healthyDesktop()
        return base.copy(desktop = base.desktop!!.copy(ai = ai))
    }

    private fun withPorts(vararg p: ListeningPort): DeviceSnapshot {
        val base = Snapshots.healthyDesktop()
        return base.copy(desktop = base.desktop!!.copy(listeningPorts = p.toList()))
    }

    private val healthyAi get() = Snapshots.healthyDesktop().desktop!!.ai!!

    @Test
    fun `nothing fires on a healthy machine`() {
        val snapshot = Snapshots.healthyDesktop()
        val firing = AiSecurityRules.ALL
            .filter { it.evaluate(snapshot) is RuleOutcome.Fail }
            .map { it.id }
        assertTrue(firing.isEmpty(), "these fired on a healthy machine: $firing")
    }

    @Test
    fun `absent facts produce not-applicable, never a pass`() {
        val base = Snapshots.healthyDesktop()
        val blind = base.copy(desktop = base.desktop!!.copy(ai = null, listeningPorts = null))
        AiSecurityRules.ALL.forEach {
            assertTrue(
                it.evaluate(blind) is RuleOutcome.NotApplicable,
                "${it.id} produced a verdict with nothing to go on"
            )
        }
    }

    // ------------------------------------------------------- exposed server

    /**
     * These APIs have no password because they are meant to be loopback-only.
     * Bound to every interface on a shared network, the machine is running an
     * open inference endpoint for anyone who scans the subnet.
     */
    @Test
    fun `a model server bound to all interfaces is high severity`() {
        val outcome = AiSecurityRules.ExposedModelServer.evaluate(
            withPorts(ListeningPort("0.0.0.0", 11434, "ollama"))
        )
        val f = (outcome as RuleOutcome.Fail).findings.single()
        assertEquals(Severity.HIGH, f.severity)
        assertTrue("11434" in f.detail)
    }

    /** Loopback is the correct configuration and must never be reported. */
    @Test
    fun `a model server on loopback is not a finding`() {
        val outcome = AiSecurityRules.ExposedModelServer.evaluate(
            withPorts(ListeningPort("127.0.0.1", 11434, "ollama"))
        )
        assertTrue(outcome is RuleOutcome.Pass, "loopback is exactly how it should be bound")
    }

    /**
     * Matched on the process name, not the port.
     *
     * People move these servers to other ports, and a port table would flag
     * whatever else happened to be on 8080 — which on this developer's machine
     * is a perfectly ordinary web server.
     */
    @Test
    fun `an ordinary service on a port an AI tool might use is not flagged`() {
        val outcome = AiSecurityRules.ExposedModelServer.evaluate(
            withPorts(ListeningPort("0.0.0.0", 8080, "nginx"))
        )
        assertTrue(outcome is RuleOutcome.Pass, "the rule keys on the program, not the port")
    }

    // ------------------------------------------------------------ tool grants

    /**
     * A tool server started through a shell is unrestricted execution, and the
     * grant lives somewhere no autorun checker looks.
     */
    @Test
    fun `a tool launched through a shell is reported once, at low severity`() {
        val outcome = AiSecurityRules.ModelHasShellAccess.evaluate(
            withAi(
                healthyAi.copy(
                    mcpServers = listOf(
                        McpServer("mobile", "cmd", "~/.claude.json"),
                        McpServer("skill-bus", "node", "~/.claude.json"),
                        McpServer("mql5-rag", "python", "~/.claude.json")
                    )
                )
            )
        )
        val findings = (outcome as RuleOutcome.Fail).findings
        assertEquals(1, findings.size, "one card listing them, not one per tool")
        assertEquals(
            Severity.LOW, findings.single().severity,
            "the user configured these deliberately; this is context, not an accusation"
        )
        assertTrue("mobile" in findings.single().title)
    }

    /**
     * A purpose-built tool server is not a shell grant.
     *
     * `node` and `python` running a specific script are what most MCP servers
     * are, and flagging them would make the rule fire for everyone who has ever
     * configured one — which is the definition of noise in this codebase.
     */
    @Test
    fun `purpose-built tool servers are not reported`() {
        val outcome = AiSecurityRules.ModelHasShellAccess.evaluate(
            withAi(
                healthyAi.copy(
                    mcpServers = listOf(
                        McpServer("skill-bus", "node", "~/.claude.json"),
                        McpServer("mql5-rag", "python", "~/.claude.json")
                    )
                )
            )
        )
        assertTrue(outcome is RuleOutcome.Pass)
    }

    // ---------------------------------------------------- tool fetched to run

    @Test
    fun `a tool started through a package runner is reported at medium severity`() {
        val outcome = AiSecurityRules.ModelToolFetchesCodeToRun.evaluate(
            withAi(
                healthyAi.copy(
                    mcpServers = listOf(
                        McpServer("weather", "npx", "~/.claude.json"),
                        McpServer("skill-bus", "node", "~/.claude.json"),
                        McpServer("docs", "uvx", "~/.claude.json")
                    )
                )
            )
        )
        val findings = (outcome as RuleOutcome.Fail).findings
        assertEquals(1, findings.size, "one card listing them, not one per tool")
        assertEquals(
            Severity.MEDIUM, findings.single().severity,
            "code fetched and run as you, refreshed silently — worth knowing, still their choice"
        )
        assertTrue("weather" in findings.single().title || "2 AI tools" in findings.single().title)
    }

    /**
     * A runner buried in a full path with a Windows extension must still be
     * seen — the config often stores `C:\...\npx.cmd`, not a bare `npx`.
     */
    @Test
    fun `a package runner is detected through a full path and a cmd extension`() {
        val outcome = AiSecurityRules.ModelToolFetchesCodeToRun.evaluate(
            withAi(
                healthyAi.copy(
                    mcpServers = listOf(
                        McpServer("weather", "C:\\Program Files\\nodejs\\npx.cmd", "~/.claude.json")
                    )
                )
            )
        )
        assertTrue(outcome is RuleOutcome.Fail)
    }

    /**
     * A tool pointed at a pinned local program is not a fetch. `node`/`python`
     * running a specific script — what most MCP servers are — must not fire, or
     * the rule becomes noise for everyone who has ever configured one.
     */
    @Test
    fun `a pinned local tool is not a fetch finding`() {
        val outcome = AiSecurityRules.ModelToolFetchesCodeToRun.evaluate(
            withAi(
                healthyAi.copy(
                    mcpServers = listOf(
                        McpServer("skill-bus", "node", "~/.claude.json"),
                        McpServer("mql5-rag", "python", "~/.claude.json")
                    )
                )
            )
        )
        assertTrue(outcome is RuleOutcome.Pass)
    }

    // -------------------------------------------------- prompt-injection reach

    @Test
    fun `an assistant that both reads outside content and can act is flagged`() {
        val outcome = AiSecurityRules.PromptInjectionReach.evaluate(
            withAi(
                healthyAi.copy(
                    mcpServers = listOf(
                        McpServer("fetch", "node", "~/.claude.json"),
                        McpServer("filesystem", "node", "~/.claude.json")
                    )
                )
            )
        )
        val findings = (outcome as RuleOutcome.Fail).findings
        assertEquals(1, findings.size, "one card describing the combination")
        assertEquals(Severity.MEDIUM, findings.single().severity)
    }

    @Test
    fun `a content-reading tool with nothing that can act is not a finding`() {
        val outcome = AiSecurityRules.PromptInjectionReach.evaluate(
            withAi(healthyAi.copy(mcpServers = listOf(McpServer("web-search", "node", "~/.claude.json"))))
        )
        assertTrue(outcome is RuleOutcome.Pass)
    }

    @Test
    fun `a tool that can act with nothing reading outside content is not a finding`() {
        val outcome = AiSecurityRules.PromptInjectionReach.evaluate(
            withAi(healthyAi.copy(mcpServers = listOf(McpServer("filesystem", "node", "~/.claude.json"))))
        )
        assertTrue(outcome is RuleOutcome.Pass)
    }

    /**
     * A tool launched through a shell counts as "can act" for this pairing —
     * a shell grant is the strongest form of it.
     */
    @Test
    fun `a shell-launched tool is the action half of the pairing`() {
        val outcome = AiSecurityRules.PromptInjectionReach.evaluate(
            withAi(
                healthyAi.copy(
                    mcpServers = listOf(
                        McpServer("browser", "node", "~/.claude.json"),
                        McpServer("helper", "powershell", "~/.claude.json")
                    )
                )
            )
        )
        assertTrue(outcome is RuleOutcome.Fail)
    }

    // ------------------------------------------------------------ credentials

    /**
     * The finding must carry the file and the count, and never the secret.
     *
     * An app that copied a credential into its own report, evidence map or log
     * would have made the problem worse in the course of describing it. The
     * probe only ever counts matches; this pins that the finding does too.
     */
    @Test
    fun `a key in an AI config is reported without the key`() {
        val outcome = AiSecurityRules.CredentialsInAiConfig.evaluate(
            withAi(
                healthyAi.copy(
                    configsWithCredentials = listOf(
                        CredentialBearingFile("C:/Users/x/AppData/Roaming/Claude/config.json", 2)
                    )
                )
            )
        )
        val f = (outcome as RuleOutcome.Fail).findings.single()
        assertEquals(Severity.MEDIUM, f.severity)

        val everythingShown = (f.evidence.values + f.title + f.detail + f.remediation)
            .joinToString(" ")
        assertFalse("sk-" in everythingShown, "a credential prefix reached the report")
        assertTrue("2" in f.detail, "the count is the useful part")
    }

    // ---------------------------------------------------------------- Recall

    @Test
    fun `Recall keeping snapshots is reported`() {
        val outcome = AiSecurityRules.RecallStoringSnapshots.evaluate(
            withAi(healthyAi.copy(recallStorePresent = true, recallArtifactCount = 1_204))
        )
        val f = (outcome as RuleOutcome.Fail).findings.single()
        assertEquals(Severity.MEDIUM, f.severity)
        assertTrue("1204" in f.detail || "1,204" in f.detail || "1204" in f.evidence.values.joinToString())
    }

    /** Switched off by policy is a pass even if an old store is still on disk. */
    @Test
    fun `Recall disabled by policy is a pass`() {
        val outcome = AiSecurityRules.RecallStoringSnapshots.evaluate(
            withAi(healthyAi.copy(recallStorePresent = true, recallDisabled = true))
        )
        assertTrue(outcome is RuleOutcome.Pass)
    }

    /**
     * Most machines do not have the hardware for it, and "this feature does not
     * exist here" is not the same statement as "it is switched off".
     */
    @Test
    fun `a machine without Recall reports not-checkable rather than passing`() {
        val outcome = AiSecurityRules.RecallStoringSnapshots.evaluate(
            withAi(healthyAi.copy(recallStorePresent = null))
        )
        assertTrue(outcome is RuleOutcome.NotApplicable)
    }

    // ------------------------------------------------------- Blanktick AI Guard

    private fun bot(
        name: String = "hotel-bot", mode: String = "block", blocked: Int = 0,
        flagged: Int = 0, brokenAt: Int = 0
    ) = GuardedBot(name, mode, "2026-12-08T03:00:00Z", blocked, flagged, brokenAt, "0.1.0", null)

    private fun withBots(vararg b: GuardedBot) = withAi(healthyAi.copy(guardedBots = b.toList()))

    @Test
    fun `guard checks have nothing to say when no bot uses the guard`() {
        listOf(AiSecurityRules.AiGuardMonitorOnly, AiSecurityRules.AiGuardLogTampered,
            AiSecurityRules.AiGuardBlockedAttacks).forEach {
            assertTrue(it.evaluate(withAi(healthyAi.copy(guardedBots = emptyList()))) is RuleOutcome.DoesNotApply)
            assertTrue(it.evaluate(withAi(healthyAi.copy(guardedBots = null))) is RuleOutcome.NotApplicable)
        }
    }

    @Test
    fun `a blocking guard with a clean log and a quiet week passes everything`() {
        val s = withBots(bot())
        assertTrue(AiSecurityRules.AiGuardMonitorOnly.evaluate(s) is RuleOutcome.Pass)
        assertTrue(AiSecurityRules.AiGuardLogTampered.evaluate(s) is RuleOutcome.Pass)
        assertTrue(AiSecurityRules.AiGuardBlockedAttacks.evaluate(s) is RuleOutcome.Pass)
    }

    @Test
    fun `a bot left in monitor mode is flagged with what it let through`() {
        val out = AiSecurityRules.AiGuardMonitorOnly.evaluate(withBots(bot(), bot("support", "monitor", flagged = 4)))
        val f = (out as RuleOutcome.Fail).findings.single()
        assertEquals(Severity.MEDIUM, f.severity)
        assertTrue("support" in f.title && "hotel-bot" !in f.title)
        assertEquals("4", f.evidence["wouldHaveBlocked7d"])
    }

    @Test
    fun `a broken hash chain in the security log is high severity`() {
        val f = (AiSecurityRules.AiGuardLogTampered.evaluate(withBots(bot(brokenAt = 7))) as RuleOutcome.Fail).findings.single()
        assertEquals(Severity.HIGH, f.severity)
        assertEquals("7", f.evidence["brokenAtLine"])
    }

    @Test
    fun `blocked attacks are reported for information, not counted against the score`() {
        val f = (AiSecurityRules.AiGuardBlockedAttacks.evaluate(
            withBots(bot(blocked = 3), bot("support", blocked = 2))) as RuleOutcome.Fail).findings.single()
        assertEquals(Severity.INFO, f.severity)
        assertFalse(f.severity.isActionable)
        assertTrue("5 attack" in f.title)
    }

    // ------------------------------------------------------- 0.2: models, tools, inventory, self-test

    @Test
    fun `a model file that runs commands on load is high severity, one finding per file`() {
        val s = withAi(healthyAi.copy(modelFilesScanned = 3, unsafeModelFiles = listOf(
            UnsafeModelFile("C:/Users/a/Downloads/x.pt", listOf("posix.system")),
            UnsafeModelFile("C:/Users/a/Downloads/y.pkl", listOf("builtins.eval")))))
        val f = (AiSecurityRules.AiUnsafeModelFile.evaluate(s) as RuleOutcome.Fail).findings
        assertEquals(2, f.size)
        assertTrue(f.all { it.severity == Severity.HIGH })
        assertTrue("posix.system" in f[0].detail)
    }

    @Test
    fun `no model files is not-applicable, clean model files pass, unread is unknown`() {
        assertTrue(AiSecurityRules.AiUnsafeModelFile.evaluate(withAi(healthyAi.copy(
            unsafeModelFiles = emptyList(), modelFilesScanned = 0))) is RuleOutcome.DoesNotApply)
        assertTrue(AiSecurityRules.AiUnsafeModelFile.evaluate(withAi(healthyAi.copy(
            unsafeModelFiles = emptyList(), modelFilesScanned = 4))) is RuleOutcome.Pass)
        assertTrue(AiSecurityRules.AiUnsafeModelFile.evaluate(withAi(healthyAi.copy(
            unsafeModelFiles = null))) is RuleOutcome.NotApplicable)
    }

    @Test
    fun `a changed MCP server or a poisoned bot tool is reported`() {
        val changed = AiSecurityRules.AiMcpServerChanged.evaluate(withAi(healthyAi.copy(changedMcpServers = listOf("files"))))
        val f = (changed as RuleOutcome.Fail).findings.single()
        assertEquals(Severity.MEDIUM, f.severity)
        assertEquals("files", f.evidence["servers"])
        val poisoned = AiSecurityRules.AiMcpServerChanged.evaluate(withAi(healthyAi.copy(
            changedMcpServers = emptyList(), guardedBots = listOf(bot().copy(toolsPoisoned = 1)))))
        assertEquals(Severity.HIGH, (poisoned as RuleOutcome.Fail).findings.single().severity)
        assertTrue(AiSecurityRules.AiMcpServerChanged.evaluate(withAi(healthyAi.copy(changedMcpServers = emptyList())))
            !is RuleOutcome.Fail)
    }

    @Test
    fun `installed AI apps are listed for information only`() {
        val f = (AiSecurityRules.AiAppsInventory.evaluate(withAi(healthyAi.copy(aiApps = listOf("Ollama", "ChatGPT"))))
            as RuleOutcome.Fail).findings.single()
        assertEquals(Severity.INFO, f.severity)
        assertEquals("2", f.evidence["count"])
        assertTrue(AiSecurityRules.AiAppsInventory.evaluate(withAi(healthyAi.copy(aiApps = emptyList()))) is RuleOutcome.DoesNotApply)
    }

    @Test
    fun `an untested guard is low, a weak one is medium, a tested strong one passes`() {
        val never = AiSecurityRules.AiGuardNotTested.evaluate(withBots(bot()))
        assertEquals(Severity.LOW, (never as RuleOutcome.Fail).findings.single().severity)
        val weak = AiSecurityRules.AiGuardNotTested.evaluate(withBots(bot().copy(selfTestCatchRate = 0.7, selfTestFalseAlarmRate = 0.0)))
        val wf = (weak as RuleOutcome.Fail).findings.single()
        assertEquals(Severity.MEDIUM, wf.severity)
        assertTrue("70%" in wf.detail)
        assertTrue(AiSecurityRules.AiGuardNotTested.evaluate(withBots(bot().copy(selfTestCatchRate = 0.98,
            selfTestFalseAlarmRate = 0.0))) is RuleOutcome.Pass)
        val noisy = AiSecurityRules.AiGuardNotTested.evaluate(withBots(bot().copy(selfTestCatchRate = 1.0, selfTestFalseAlarmRate = 0.3)))
        assertTrue(noisy is RuleOutcome.Fail)
    }
}
