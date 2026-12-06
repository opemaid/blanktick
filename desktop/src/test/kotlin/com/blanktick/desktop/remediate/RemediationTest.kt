package com.blanktick.desktop.remediate

import com.blanktick.core.DefaultRules
import com.blanktick.desktop.Settings
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail

class RemediationTest {

    private val isWindows = System.getProperty("os.name").orEmpty().lowercase().contains("win")

    private val smb1 = Target("DSK-NET-003", "smb1", emptyMap(), "SMBv1 is on")
    private val smb1Fix = FixCatalog.byId("smb1-off")!!

    private fun tempJournal(): File = Files.createTempDirectory("bt-journal-").toFile().resolve("fixes.jsonl")

    private val neverRun: (String, Boolean, Long) -> FixRunner.Run = { _, _, _ -> fail("nothing may run") }

    // ------------------------------------------------------------- catalog

    @Test
    fun `every fix points at a rule that exists`() {
        val ruleIds = DefaultRules.ALL.map { it.id }.toSet()
        val unknown = FixCatalog.all.filter { it.ruleId !in ruleIds }.map { "${it.id} -> ${it.ruleId}" }
        assertTrue(unknown.isEmpty(), "fixes for rules that do not exist: $unknown")
    }

    @Test
    fun `the catalog size matches what README, site and Store listing promise`() {
        // Public copy says "N fixes are automatic, M guided" and "for R findings it can make
        // the change itself". Change those texts when this fails, not this test.
        val auto = FixCatalog.all.filter { it.mode == FixMode.AUTOMATIC }
        val guided = FixCatalog.all.filter { it.mode == FixMode.GUIDED }
        val autoRules = auto.map { it.ruleId }.toSet().size
        assertEquals(
            "automatic=49 guided=16 autoRules=39",
            "automatic=${auto.size} guided=${guided.size} autoRules=$autoRules"
        )
    }

    @Test
    fun `fix ids are unique`() {
        val dupes = FixCatalog.all.groupBy { it.id }.filter { it.value.size > 1 }.keys
        assertTrue(dupes.isEmpty(), "duplicate fix ids: $dupes")
    }

    @Test
    fun `every fix ships its scripts, and undo exists exactly where undo is promised`() {
        for (f in FixCatalog.all) {
            assertNotNull(FixScripts.resource("${f.script}.apply.ps1"), "${f.id} has no apply script")
            if (f.mode == FixMode.AUTOMATIC && f.reversible) {
                assertNotNull(FixScripts.resource("${f.script}.undo.ps1"), "${f.id} promises undo but has no undo script")
            }
        }
    }

    @Test
    fun `every value a fix verifies is one its script actually reports`() {
        for (f in FixCatalog.all) {
            if (f.verify.isEmpty()) continue
            val script = FixScripts.resource("${f.script}.apply.ps1")!!
            for (k in f.verify.keys) {
                assertTrue(script.contains("After '$k'"), "${f.id} verifies '$k' but its script never reports it")
            }
        }
    }

    @Test
    fun `a read-back that disagrees is reported as not taken, one that agrees as confirmed`() {
        val ok = Remediator.verify(smb1Fix, FixResult(FixStatus.APPLIED, "Done: x.", "smb1-off", smb1, after = mapOf("SMB1" to "0")))
        assertEquals(true, ok.verified)
        assertTrue(ok.message.startsWith("Confirmed"))
        val bad = Remediator.verify(smb1Fix, FixResult(FixStatus.APPLIED, "Done: x.", "smb1-off", smb1, after = mapOf("SMB1" to "1")))
        assertEquals(false, bad.verified)
        assertTrue(bad.message.contains("did not take"))
        assertEquals(FixStatus.APPLIED, bad.status, "it still ran, so it stays undoable")
    }

    @Test
    fun `guided fixes never ask for admin`() {
        FixCatalog.all.filter { it.mode == FixMode.GUIDED }.forEach {
            assertFalse(it.needsAdmin(smb1), "${it.id} is guided but would elevate")
        }
    }

    // ------------------------------------------------------------- quoting

    @Test
    fun `lit doubles every character PowerShell reads as a single quote`() {
        assertEquals("'a''b\u2019\u2019c\u2018\u2018d\u201A\u201Ae\u201B\u201Bf'", FixScripts.lit("a'b\u2019c\u2018d\u201Ae\u201Bf"))
        assertEquals("''", FixScripts.lit(""))
    }

    @Test
    fun `lit refuses line breaks rather than pass them to a script`() {
        assertFailsWith<IllegalArgumentException> { FixScripts.lit("a\nb") }
        assertFailsWith<IllegalArgumentException> { FixScripts.lit("a\rb") }
    }

    // ---------------------------------------------------------- the AI gate

    @Test
    fun `an assistant cannot apply a fix while the setting is off`() {
        val journal = tempJournal()
        val r = Remediator.apply(smb1Fix, smb1, Actor.AI, Settings(allowAiFixes = false), journal, neverRun)
        assertEquals(FixStatus.REFUSED, r.status)
        assertFalse(journal.exists(), "a refused call must leave no trace of having run")
    }

    @Test
    fun `an assistant cannot undo while the setting is off`() {
        val journal = tempJournal()
        val applied = FixJournal.append("smb1-off", smb1, Actor.USER, FixStatus.APPLIED, "", mapOf("SMB1" to "1"), emptyMap(), at = journal)
        val r = Remediator.undo(applied.id, Actor.AI, Settings(allowAiFixes = false), journal, neverRun)
        assertEquals(FixStatus.REFUSED, r.status)
    }

    // ------------------------------------------------- apply, log and undo

    @Test
    fun `an applied fix is logged with what it replaced, and undoes once`() {
        if (!isWindows) return
        val journal = tempJournal()
        val ran = mutableListOf<Boolean>()
        val applyRunner: (String, Boolean, Long) -> FixRunner.Run = { script, elevated, _ ->
            ran += elevated
            assertTrue(script.contains("\$Target = @{ RuleId = 'DSK-NET-003'; Subject = 'smb1'"))
            FixRunner.Run(listOf("before.SMB1=1", "after.SMB1=0", "result=ok"))
        }
        val r = Remediator.apply(smb1Fix, smb1, Actor.AI, Settings(allowAiFixes = true), journal, applyRunner) { _, _, _ -> AiApproval.Answer.APPROVED }
        assertEquals(FixStatus.APPLIED, r.status, r.message)
        assertEquals(listOf(true), ran, "smb1-off needs admin, so it must take the elevated path")
        assertEquals(mapOf("SMB1" to "1"), r.before)
        val id = assertNotNull(r.journalId)
        assertTrue(FixJournal.undoable(FixJournal.find(id, journal)!!, journal))

        val undoRunner: (String, Boolean, Long) -> FixRunner.Run = { script, _, _ ->
            assertTrue(script.contains("\$Before = @{ 'SMB1' = '1' }"), "undo must receive the captured value")
            FixRunner.Run(listOf("result=ok"))
        }
        val u = Remediator.undo(id, Actor.USER, Settings(), journal, undoRunner)
        assertEquals(FixStatus.UNDONE, u.status, u.message)
        assertFalse(FixJournal.undoable(FixJournal.find(id, journal)!!, journal), "an undone fix cannot be undone twice")
        assertEquals(FixStatus.REFUSED, Remediator.undo(id, Actor.USER, Settings(), journal, undoRunner).status)
    }

    @Test
    fun `two undos of one fix at the same moment run once`() {
        if (!isWindows) return
        val journal = tempJournal()
        val e = FixJournal.append("smb1-off", smb1, Actor.USER, FixStatus.APPLIED, "", mapOf("SMB1" to "1"), emptyMap(), at = journal)
        val runs = java.util.concurrent.atomic.AtomicInteger()
        val slowRunner: (String, Boolean, Long) -> FixRunner.Run = { _, _, _ ->
            runs.incrementAndGet()
            Thread.sleep(300) // the window in which a second undo used to slip through
            FixRunner.Run(listOf("result=ok"))
        }
        val start = java.util.concurrent.CountDownLatch(1)
        val results = java.util.Collections.synchronizedList(mutableListOf<FixStatus>())
        val threads = List(2) {
            Thread { start.await(); results += Remediator.undo(e.id, Actor.USER, Settings(), journal, slowRunner).status }
        }
        threads.forEach { it.start() }
        start.countDown()
        threads.forEach { it.join() }
        assertEquals(1, runs.get(), "the undo script must run once")
        assertEquals(setOf(FixStatus.UNDONE, FixStatus.REFUSED), results.toSet())
        assertEquals(1, FixJournal.all(journal).count { it.undoes == e.id })
    }

    @Test
    fun `an AI admin fix waits for the person's approval, and a no runs nothing`() {
        if (!isWindows) return
        for (answer in listOf(AiApproval.Answer.DECLINED, AiApproval.Answer.TIMED_OUT, AiApproval.Answer.NO_DISPLAY)) {
            val journal = tempJournal()
            val r = Remediator.apply(smb1Fix, smb1, Actor.AI, Settings(allowAiFixes = true), journal, neverRun) { _, _, _ -> answer }
            assertTrue(r.status == FixStatus.CANCELLED || r.status == FixStatus.REFUSED, "$answer -> ${r.status}")
            assertFalse(journal.exists(), "$answer must leave no log entry")
        }
    }

    @Test
    fun `the person pressing Fix is never shown the AI approval window`() {
        if (!isWindows) return
        var asked = false
        Remediator.apply(smb1Fix, smb1, Actor.USER, Settings(), tempJournal(), { _, _, _ -> FixRunner.Run(listOf("result=ok")) }) { _, _, _ ->
            asked = true; AiApproval.Answer.APPROVED
        }
        assertFalse(asked)
    }

    @Test
    fun `a batch elevates once for all admin fixes and keeps per-user fixes unelevated`() {
        if (!isWindows) return
        val admin1 = FixCatalog.byId("uac-secure-desktop")!! to Target("DSK-UAC-001", "secureDesktop", emptyMap(), "")
        val admin2 = FixCatalog.byId("ps-logging-on")!! to Target("DSK-PS-002", "", emptyMap(), "")
        val user1 = FixCatalog.byId("lock-on-wake")!! to Target("DSK-LOCK-001", "", emptyMap(), "")
        val runs = mutableListOf<Boolean>()
        val journal = tempJournal()
        val results = Remediator.applyBatch(listOf(admin1, user1, admin2), Settings(), journal) { script, elevated, _ ->
            runs += elevated
            val n = Regex("@@fix=").findAll(script).count()
            FixRunner.Run((0 until n).flatMap { i -> listOf("@@fix=$i", "before.k=$i", "result=ok") })
        }
        assertEquals(listOf(false, true), runs, "one unelevated run for per-user fixes, then ONE elevated run")
        assertEquals(3, results.count { it.status == FixStatus.APPLIED })
        assertEquals(3, FixJournal.all(journal).size, "each fix gets its own undoable entry")
    }

    @Test
    fun `a batch refuses fixes that are not safe to group`() {
        val smb = FixCatalog.byId("smb1-off")!! // has side effects
        assertFalse(Remediator.isSafeForBatch(smb))
        val r = Remediator.applyBatch(listOf(smb to smb1), Settings(), tempJournal(), neverRun)
        assertEquals(FixStatus.REFUSED, r.single().status)
    }

    @Test
    fun `two composed scripts in one PowerShell keep their own targets and outputs`() {
        if (!isWindows) return
        val a = FixScripts.compose("After 'subject' \$Target.Subject", Target("R", "first", emptyMap(), ""))
        val b = FixScripts.compose("After 'subject' \$Target.Subject", Target("R", "second", emptyMap(), ""))
        val script = "Write-Output '@@fix=0'\r\n& {\r\n$a}\r\nWrite-Output '@@fix=1'\r\n& {\r\n$b}\r\n"
        val run = FixRunner.runElevated(script, 60, useRunAs = false)
        val parts = Remediator.splitBatch(run.lines, 2)
        assertEquals("first", FixScripts.parse(parts[0]).after["subject"])
        assertEquals("second", FixScripts.parse(parts[1]).after["subject"])
        assertEquals("ok", FixScripts.parse(parts[1]).result)
    }

    @Test
    fun `the fix lock holds against a second process`() {
        val journal = tempJournal()
        val probe = File(journal.parentFile, "Probe.java")
        probe.writeText(
            """
            import java.nio.channels.FileChannel; import java.nio.file.*;
            public class Probe { public static void main(String[] a) throws Exception {
              try (FileChannel ch = FileChannel.open(Path.of(a[0]), StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
                System.out.println(ch.tryLock() == null ? "BLOCKED" : "GOT_LOCK");
              } } }
            """.trimIndent()
        )
        val java = File(System.getProperty("java.home"), "bin/java").absolutePath
        fun other(): String = ProcessBuilder(java, probe.absolutePath, File(journal.parentFile, "fixes.lock").absolutePath)
            .redirectErrorStream(true).start().let { p -> p.inputStream.bufferedReader().readText().also { p.waitFor() } }.trim()

        val whileHeld = FixLock.hold(journal) { other() }
        assertEquals("BLOCKED", whileHeld.lines().last(), "another process must not get the lock while a fix runs")
        assertEquals("GOT_LOCK", other().lines().last(), "and must get it once the fix is done")
    }

    @Test
    fun `a declined UAC prompt changes nothing and is not logged`() {
        if (!isWindows) return
        val journal = tempJournal()
        val r = Remediator.apply(smb1Fix, smb1, Actor.USER, Settings(), journal, runner = { _, _, _ -> FixRunner.Run(emptyList(), cancelled = true) })
        assertEquals(FixStatus.CANCELLED, r.status)
        assertFalse(journal.exists())
    }

    @Test
    fun `a script error is a failure that carries its message`() {
        if (!isWindows) return
        val r = Remediator.apply(smb1Fix, smb1, Actor.USER, Settings(), tempJournal(), runner = { _, _, _ ->
            FixRunner.Run(listOf("result=error", "error=Access is denied"))
        })
        assertEquals(FixStatus.FAILED, r.status)
        assertTrue(r.message.contains("Access is denied"))
    }

    @Test
    fun `an irreversible fix refuses undo and says why`() {
        if (!isWindows) return
        val journal = tempJournal()
        val t = Target("DSK-CRED-002", "", emptyMap(), "stored password")
        val e = FixJournal.append("autologon-password-remove", t, Actor.USER, FixStatus.APPLIED, "", emptyMap(), emptyMap(), at = journal)
        val r = Remediator.undo(e.id, Actor.USER, Settings(), journal, neverRun)
        assertEquals(FixStatus.REFUSED, r.status)
        assertTrue(r.message.contains("password"))
    }

    @Test
    fun `eligibility checks keep odd targets away from their fixes`() {
        val autorun = FixCatalog.byId("autorun-disable")!!
        assertFalse(autorun.matches(Target("DSK-AUTO-001", "x", mapOf("location" to "HKLM:\\SYSTEM\\Elsewhere"), "")))
        assertTrue(autorun.matches(Target("DSK-AUTO-001", "x", mapOf("location" to "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"), "")))
        assertFalse(autorun.needsAdmin(Target("DSK-AUTO-001", "x", mapOf("location" to "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"), "")))
        assertTrue(autorun.needsAdmin(Target("DSK-AUTO-001", "x", mapOf("location" to "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"), "")))
        val svc = FixCatalog.byId("service-path-quote")!!
        assertFalse(svc.matches(Target("DSK-SVC-001", "a\\..\\b", emptyMap(), "")))
        val task = FixCatalog.byId("autorun-task-disable")!!
        assertTrue(task.matches(Target("DSK-AUTO-001", "Updater", mapOf("location" to "Scheduled task \\Vendor\\"), "")))
        assertFalse(task.matches(Target("DSK-AUTO-001", "X", mapOf("location" to "Scheduled task \\Microsoft\\Windows\\"), "")))
        val wmi = FixCatalog.byId("autorun-wmi-remove-unsigned")!!
        assertTrue(wmi.matches(Target("DSK-MAL-002", "evil", mapOf("location" to "WMI subscription"), "")))
        assertFalse(wmi.matches(Target("DSK-MAL-002", "SCM Event Log Filter", mapOf("location" to "WMI subscription"), "")))
        assertFalse(FixCatalog.byId("autorun-disable")!!.matches(Target("DSK-AUTO-001", "x", mapOf("location" to "Service"), "")))
        val cert = FixCatalog.byId("root-cert-remove")!!
        assertFalse(cert.matches(Target("DSK-CA-001", "x", mapOf("thumbprint" to "not-a-thumbprint"), "")))
    }

    // ----------------------------------------- against real PowerShell (Windows)

    private val hostile = "x'; Remove-Item -Recurse C:\\ ; '\u2019\u2018 \$(Get-Date) `whoami` \"q\""

    @Test
    fun `every composed script parses, even around a hostile target`() {
        if (!isWindows) return
        val dir = Files.createTempDirectory("bt-parse-").toFile()
        val t = Target("R", hostile, mapOf("location" to hostile, "entries" to hostile, "path" to hostile), hostile)
        for (f in FixCatalog.all) {
            File(dir, "${f.id}.apply.ps1").writeText(FixScripts.applyScript(f, t), Charsets.UTF_8)
            if (f.mode == FixMode.AUTOMATIC && f.reversible) {
                File(dir, "${f.id}.undo.ps1").writeText(FixScripts.undoScript(f, t, mapOf("k" to hostile)), Charsets.UTF_8)
            }
        }
        val check = """
            ${'$'}bad = 0
            foreach (${'$'}f in Get-ChildItem -LiteralPath ${FixScripts.lit(dir.absolutePath)} -Filter *.ps1) {
              ${'$'}t = ${'$'}null; ${'$'}e = ${'$'}null
              [System.Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText(${'$'}f.FullName), [ref]${'$'}t, [ref]${'$'}e) | Out-Null
              foreach (${'$'}x in ${'$'}e) { ${'$'}bad++; Write-Output (${'$'}f.Name + ': ' + ${'$'}x.Message) }
            }
            Write-Output ('errors=' + ${'$'}bad)
        """.trimIndent()
        val out = com.blanktick.desktop.collect.Shell.powershell(check, timeoutSeconds = 120)
        assertNotNull(out, "PowerShell did not run")
        assertTrue(out.lines().any { it.trim() == "errors=0" }, out)
        dir.deleteRecursively()
    }

    @Test
    fun `a hostile subject arrives as data, character for character`() {
        if (!isWindows) return
        val t = Target("R", hostile, emptyMap(), "")
        val script = FixScripts.compose(
            "Write-Output ('codes=' + ((${'$'}Target.Subject.ToCharArray() | ForEach-Object { [int]${'$'}_ }) -join ','))", t
        )
        val run = FixRunner.run(script, elevated = false, timeoutSeconds = 60)
        val codes = run.lines.firstOrNull { it.startsWith("codes=") }?.removePrefix("codes=")?.trim()
        assertEquals(hostile.map { it.code }.joinToString(","), codes, run.lines.joinToString("\n"))
        assertTrue(run.lines.any { it.trim() == "result=ok" })
    }

    @Test
    fun `the elevated bootstrap runs a verified script and returns its output`() {
        if (!isWindows) return
        val script = FixScripts.compose("Before 'x' 1\r\nAfter 'x' 2", smb1)
        val run = FixRunner.runElevated(script, timeoutSeconds = 60, useRunAs = false)
        assertEquals(null, run.failure)
        val out = FixScripts.parse(run.lines)
        assertEquals("ok", out.result, run.lines.joinToString("\n"))
        assertEquals(mapOf("x" to "1"), out.before)
        assertEquals(mapOf("x" to "2"), out.after)
    }

    @Test
    fun `the elevated bootstrap refuses a script whose hash does not match`() {
        if (!isWindows) return
        val marker = File(Files.createTempDirectory("bt-tamper-").toFile(), "ran.txt")
        val script = "Set-Content -LiteralPath ${FixScripts.lit(marker.absolutePath)} -Value 'ran'"
        val run = FixRunner.runElevated(script, timeoutSeconds = 60, useRunAs = false, hashOverride = "0".repeat(64))
        assertTrue(run.tampered, "a hash mismatch must be reported as tampering: $run")
        assertFalse(marker.exists(), "a script that failed its hash check must not run")
    }
}
