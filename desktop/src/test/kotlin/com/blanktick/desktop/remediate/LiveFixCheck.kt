package com.blanktick.desktop.remediate

import com.blanktick.core.BlanktickScanner
import com.blanktick.desktop.Settings
import com.blanktick.desktop.collect.DesktopCollector
import com.blanktick.desktop.collect.DesktopIntel
import java.nio.file.Files
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Applies and undoes REAL fixes on the machine running the tests. Off unless
 * BLANKTICK_LIVE_FIX=1, because it changes settings and shows UAC prompts that
 * a person must accept. Run by hand:
 *
 *     BLANKTICK_LIVE_FIX=1 gradlew :desktop:test --tests "*LiveFixCheck"
 */
class LiveFixCheck {

    private val live = System.getenv("BLANKTICK_LIVE_FIX") == "1"
    private val journal = Files.createTempDirectory("bt-live-").toFile().resolve("fixes.jsonl")

    private fun ps(cmd: String): String =
        com.blanktick.desktop.collect.Shell.powershell(cmd, timeoutSeconds = 30).orEmpty().trim()

    private fun log(s: String) = System.err.println("[live] $s")

    @Test
    fun `a per-user fix applies and undoes without elevation`() {
        if (!live) return
        val fix = FixCatalog.byId("ollama-localhost")!!
        val t = Target("DSK-AI-001", "11434", mapOf("port" to "11434", "process" to "ollama.exe"), "Ollama exposed")
        val read = "[Environment]::GetEnvironmentVariable('OLLAMA_HOST', 'User')"
        val before = ps(read)
        log("OLLAMA_HOST before='$before'")

        val r = Remediator.apply(fix, t, Actor.USER, Settings(), journal)
        log("apply: ${r.status} ${r.message} before=${r.before} after=${r.after}")
        assertEquals(FixStatus.APPLIED, r.status, r.message)
        assertEquals("127.0.0.1", ps(read))

        val u = Remediator.undo(r.journalId!!, Actor.USER, Settings(), journal)
        log("undo: ${u.status} ${u.message}")
        assertEquals(FixStatus.UNDONE, u.status, u.message)
        assertEquals(before, ps(read))
    }

    @Test
    fun `admin fix applies through UAC, the scan confirms it, and undo restores`() {
        if (!live) return
        val fix = FixCatalog.byId("ps-logging-on")!!
        val t = Target("DSK-PS-002", "", emptyMap(), "PowerShell commands are not being recorded")
        val read = "(Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' " +
            "-Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging"
        val before = ps(read)
        log("EnableScriptBlockLogging before='$before'")

        log(">>> UAC prompt 1 of 2 (apply) — accept it")
        val t0 = System.currentTimeMillis()
        val r = Remediator.apply(fix, t, Actor.USER, Settings(), journal)
        log("apply after ${(System.currentTimeMillis() - t0) / 1000}s: ${r.status} ${r.message} before=${r.before} after=${r.after}")
        assertEquals(FixStatus.APPLIED, r.status, r.message)
        assertEquals("1", ps(read))

        log("running a full scan to see whether DSK-PS-002 is gone (~100 s)")
        val report = BlanktickScanner().scan(
            DesktopCollector.forCurrentOs()!!.collect(DesktopIntel.load().snapshot(LocalDate.now().toString()))
        )
        val stillThere = report.result.actionableFindings.any { it.finding.ruleId == "DSK-PS-002" }
        log("scan: score=${report.result.score} DSK-PS-002 present=$stillThere")
        assertFalse(stillThere, "the scan still reports DSK-PS-002 after the fix")

        log(">>> UAC prompt 2 of 2 (undo) — accept it")
        val u = Remediator.undo(r.journalId!!, Actor.USER, Settings(), journal)
        log("undo: ${u.status} ${u.message}")
        assertEquals(FixStatus.UNDONE, u.status, u.message)
        assertEquals(before, ps(read))
        assertTrue(FixJournal.all(journal).size >= 2)
    }
}
