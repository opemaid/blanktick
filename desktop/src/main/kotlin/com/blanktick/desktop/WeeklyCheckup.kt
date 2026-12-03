package com.blanktick.desktop

import com.blanktick.core.BlanktickScanner
import com.blanktick.desktop.collect.DesktopCollector
import com.blanktick.desktop.collect.DesktopIntel
import com.blanktick.desktop.collect.Shell
import com.blanktick.desktop.remediate.FixScripts
import java.io.File
import java.security.MessageDigest
import java.time.LocalDate

/**
 * The weekly check-up: a per-user scheduled task that runs `Blanktick.exe
 * --checkup`, which scans with no window and shows one Windows notification if
 * something NEW appeared since the last check-up. Nothing new, nothing shown.
 *
 * It is the user's switch in Settings, off by default. The task runs as the
 * signed-in user, only while they are signed in, and needs no administrator
 * rights to create or remove. Between runs it keeps only SHA-256 hashes of the
 * finding ids, so the file says "these problems were present" without naming a
 * program, a path or a network.
 */
object WeeklyCheckup {

    const val TASK_PATH = "\\Blanktick\\"
    const val TASK_NAME = "Weekly check-up"

    /** The installed Blanktick.exe, or null when running from a source checkout (java.exe). */
    fun installedExe(): String? = runCatching { ProcessHandle.current().info().command().orElse(null) }
        .getOrNull()?.takeIf { it.lowercase().endsWith("blanktick.exe") }

    fun stateFile(): File = File(Settings.file().parentFile, "checkup-last.txt")

    /** @return null on success, otherwise why it could not be done. */
    fun register(exe: String? = installedExe()): String? {
        exe ?: return "The weekly check-up needs the installed Blanktick app; this copy is running from source."
        val out = Shell.powershell(
            "\$a = New-ScheduledTaskAction -Execute ${FixScripts.lit(exe)} -Argument '--checkup'\r\n" +
                "\$t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 10am\r\n" +
                "\$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)\r\n" +
                "Register-ScheduledTask -TaskPath ${FixScripts.lit(TASK_PATH)} -TaskName ${FixScripts.lit(TASK_NAME)} " +
                "-Action \$a -Trigger \$t -Settings \$s -Description 'Blanktick weekly security check-up. Turn off in Blanktick > Settings.' -Force | Out-Null\r\n" +
                "Write-Output 'ok'",
            timeoutSeconds = 60
        )
        return if (out?.lines()?.any { it.trim() == "ok" } == true) null
        else "Windows did not accept the scheduled task."
    }

    fun unregister(): String? {
        val out = Shell.powershell(
            "Get-ScheduledTask -TaskPath ${FixScripts.lit(TASK_PATH)} -TaskName ${FixScripts.lit(TASK_NAME)} -ErrorAction SilentlyContinue | " +
                "Unregister-ScheduledTask -Confirm:\$false\r\n" +
                // Remove the now-empty Blanktick folder too; Windows refuses if anything else is in it.
                "try { \$svc = New-Object -ComObject Schedule.Service; \$svc.Connect(); \$svc.GetFolder('\\').DeleteFolder('Blanktick', 0) } catch { }\r\n" +
                "Write-Output 'ok'",
            timeoutSeconds = 60
        )
        return if (out?.lines()?.any { it.trim() == "ok" } == true) null else "Windows did not remove the scheduled task."
    }

    private fun hash(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray())
        .joinToString("") { "%02x".format(it) }.take(16)

    /** Runs the scan, compares with the last check-up, notifies about new problems. */
    fun run() {
        val collector = DesktopCollector.forCurrentOs() ?: return
        val snapshot = collector.collect(DesktopIntel.load().snapshot(LocalDate.now().toString()))
        // An unfinished collection says nothing reliable about what is new.
        if (snapshot.desktop?.collectionCompleted == false) return
        val report = BlanktickScanner().scan(snapshot)
        val now = report.result.actionableFindings.map { hash(it.finding.key) }.toSet()

        val f = stateFile()
        val before = if (f.isFile) f.readLines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }.toSet() else null
        runCatching {
            f.parentFile?.mkdirs()
            f.writeText("# Blanktick weekly check-up: hashes of the problems found last time. No names or paths.\n" +
                now.joinToString("\n") + "\n")
        }
        val fresh = newProblems(before, now)
        if (fresh > 0) {
            notify(
                "Blanktick weekly check-up",
                (if (fresh == 1) "1 new problem" else "$fresh new problems") +
                    " since last week. Open Blanktick to see and fix " + (if (fresh == 1) "it." else "them.")
            )
        }
    }

    /** New since last time. The first run has nothing to compare with, so it announces nothing. */
    internal fun newProblems(before: Set<String>?, now: Set<String>): Int = if (before == null) 0 else (now - before).size

    private fun notify(title: String, text: String) {
        if (java.awt.GraphicsEnvironment.isHeadless() || !java.awt.SystemTray.isSupported()) return
        val image = runCatching {
            javax.imageio.ImageIO.read(WeeklyCheckup::class.java.getResource("/blanktick-icon-512.png"))
        }.getOrNull() ?: java.awt.image.BufferedImage(16, 16, java.awt.image.BufferedImage.TYPE_INT_ARGB)
        val icon = java.awt.TrayIcon(image, "Blanktick").apply { isImageAutoSize = true }
        val tray = java.awt.SystemTray.getSystemTray()
        runCatching {
            tray.add(icon)
            icon.displayMessage(title, text, java.awt.TrayIcon.MessageType.INFO)
            Thread.sleep(12_000) // long enough for Windows to show it before the process exits
        }
        runCatching { tray.remove(icon) }
    }
}
