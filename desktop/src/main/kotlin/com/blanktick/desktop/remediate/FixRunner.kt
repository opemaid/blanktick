package com.blanktick.desktop.remediate

import com.blanktick.desktop.collect.Shell
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

/**
 * Runs a composed fix script, elevated or not.
 *
 * ## The elevated path, and the race it closes
 *
 * `Shell.powershell` writes a script to a temp file and runs it. Its own
 * comments name the problem with doing that elevated: another process running
 * as this user can swap the file between write and execute, and the swapped
 * contents then run as administrator.
 *
 * So the elevated PowerShell is never pointed at a file to *execute*. Its whole
 * program is a one-line bootstrap passed on its command line (which another
 * process cannot rewrite after launch):
 *
 *     $s = ReadAllText(file); if (SHA256($s) != <hash>) { exit 97 }; & ScriptBlock($s)
 *
 * It reads the file into memory once, hashes *that* copy, and runs *that* copy.
 * What was checked is what runs. A swapped file fails the check and nothing
 * executes; Blanktick reports it as tampering rather than as a failed fix.
 *
 * The unelevated wrapper that calls `Start-Process -Verb RunAs` is an ordinary
 * temp file. Swapping it gains nothing: any process running as this user can
 * already ask Windows for a UAC prompt of its own. UAC is the boundary, and it
 * is not weakened here.
 *
 * The bootstrap contains no double quotes, so the raw command line survives
 * `CommandLineToArgvW` intact: PowerShell rejoins everything after `-Command`
 * with single spaces. A path with two consecutive spaces would be altered;
 * temp paths do not contain them, and the hash check would catch it if one did.
 */
object FixRunner {

    data class Run(
        val lines: List<String>,
        val cancelled: Boolean = false,
        val tampered: Boolean = false,
        val failure: String? = null
    )

    /** Exit code the bootstrap uses when the file's hash does not match. */
    const val TAMPER_EXIT = 97

    fun run(script: String, elevated: Boolean, timeoutSeconds: Long): Run =
        if (elevated) runElevated(script, timeoutSeconds, useRunAs = true)
        else runPlain(script, timeoutSeconds)

    /**
     * Unelevated fixes take the same bootstrap, minus RunAs, for one reason
     * found by test: Windows PowerShell 5.1 reads a BOM-less .ps1 as ANSI and
     * writes stdout in the OEM code page, so a value like “Büro” or a typographic
     * quote came back mangled through `Shell.powershell`. The bootstrap reads
     * the script with ReadAllText (UTF-8) and writes its output with Out-File
     * utf8, both ways round, elevated or not.
     */
    private fun runPlain(script: String, timeoutSeconds: Long): Run =
        runElevated(script, timeoutSeconds, useRunAs = false)

    /**
     * @param useRunAs false only in tests: exercises the same bootstrap and
     *   hash check through the same raw command line, without a UAC prompt.
     */
    internal fun runElevated(
        script: String,
        timeoutSeconds: Long,
        useRunAs: Boolean,
        /** Test-only: hand the bootstrap a different hash, as if the file had been swapped. */
        hashOverride: String? = null
    ): Run {
        val dir = try {
            Files.createTempDirectory("blanktick-fix-").toFile()
        } catch (e: Exception) {
            return Run(emptyList(), failure = "Could not create a temporary folder: ${e.message}")
        }
        try {
            val scriptFile = File(dir, "fix.ps1")
            val outFile = File(dir, "out.txt")
            val text = "\$ProgressPreference = 'SilentlyContinue'\r\n$script"
            scriptFile.writeText(text, Charsets.UTF_8)

            val args = bootstrapArguments(scriptFile.absolutePath, hashOverride ?: sha256Hex(text), outFile.absolutePath)
            val verb = if (useRunAs) " -Verb RunAs" else ""
            // One line, single quotes only, passed as an argument rather than a
            // file: the command line is UTF-16, so a temp path under a user name
            // like "Zoë" survives, where a BOM-less .ps1 would be read as ANSI.
            val wrapper = "try { \$exe = Join-Path \$env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'; " +
                "\$p = Start-Process -FilePath \$exe$verb -Wait -PassThru -WindowStyle Hidden -ArgumentList " +
                FixScripts.lit(args) + "; Write-Output ('exit=' + \$p.ExitCode) } " +
                // ERROR_CANCELLED (1223) surfaces as an exception from Start-Process.
                // Only that is "declined"; anything else is reported with its message.
                "catch { \$e = \$_.Exception; \$c = 0; if (\$e.InnerException) { \$c = \$e.InnerException.NativeErrorCode }; " +
                "if (\$c -eq 1223 -or \$e.Message -match 'cancel') { Write-Output 'exit=cancelled' } " +
                "else { Write-Output ('exit=error'); Write-Output ('why=' + (\$e.Message -replace '[\\r\\n]+', ' ')) } }"
            check('"' !in wrapper) { "the wrapper must not contain double quotes" }

            val res = Shell.run(
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", wrapper,
                timeoutSeconds = timeoutSeconds + 300
            )?.takeIf { it.ok }?.stdout
                ?: return Run(emptyList(), failure = "The fix did not finish in time")
            val exit = res.lines().firstOrNull { it.startsWith("exit=") }?.removePrefix("exit=")?.trim()
            val lines = if (outFile.isFile) outFile.readText(Charsets.UTF_8).removePrefix("\uFEFF").lines() else emptyList()
            return when (exit) {
                "cancelled" -> Run(emptyList(), cancelled = true)
                "error" -> Run(
                    emptyList(),
                    failure = "Windows could not start the fix: " +
                        (res.lines().firstOrNull { it.startsWith("why=") }?.removePrefix("why=")?.trim() ?: "no reason given")
                )
                TAMPER_EXIT.toString() -> Run(emptyList(), tampered = true)
                "0" -> Run(lines)
                null -> Run(lines, failure = "No exit status came back from the elevated fix")
                else -> Run(lines, failure = if (lines.any { it.startsWith("result=") }) null else "The elevated fix exited with code $exit")
            }
        } finally {
            dir.listFiles()?.forEach { runCatching { it.delete() } }
            runCatching { dir.delete() }
        }
    }

    /** The elevated PowerShell's entire command line after the executable. Public for the test. */
    internal fun bootstrapArguments(scriptPath: String, hashHex: String, outPath: String): String {
        val cmd = "\$s=[IO.File]::ReadAllText(${FixScripts.lit(scriptPath)});" +
            "\$h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash(" +
            "[Text.Encoding]::UTF8.GetBytes(\$s))).Replace('-','');" +
            "if(\$h -ne ${FixScripts.lit(hashHex)}){exit $TAMPER_EXIT};" +
            "& ([ScriptBlock]::Create(\$s)) *>&1 | Out-File -LiteralPath ${FixScripts.lit(outPath)} -Encoding utf8;" +
            "exit 0"
        check('"' !in cmd) { "the bootstrap must not contain double quotes" }
        return "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command $cmd"
    }

    internal fun sha256Hex(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02X".format(it) }
}
