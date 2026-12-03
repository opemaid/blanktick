package com.blanktick.desktop

import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import androidx.compose.ui.window.WindowPosition
import androidx.compose.ui.res.painterResource
import com.blanktick.desktop.collect.DesktopCollector
import com.blanktick.desktop.collect.DesktopIntel
import com.blanktick.desktop.history.ScanHistory
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import com.blanktick.core.RuleReport
import com.blanktick.core.ScanReport
import com.blanktick.core.model.Category
import com.blanktick.core.model.CategoryScore
import com.blanktick.core.model.Finding
import com.blanktick.core.model.Grade
import com.blanktick.core.model.Platform
import com.blanktick.core.model.ScanResult
import com.blanktick.core.model.ScoredFinding
import com.blanktick.core.model.Severity
import com.blanktick.desktop.ui.BlanktickApp
import com.blanktick.desktop.ui.BlanktickTheme
import com.blanktick.desktop.ui.LocalBlanktickColors
import com.blanktick.desktop.ui.PostureDashboard
import java.time.LocalDate

/**
 * Entry point.
 *
 * The first statement installs the runtime network blocks, before Compose,
 * Skiko or any other library has had a chance to initialise. Order matters:
 * both JVM mechanisms [NoNetwork] uses are one-shot factories, and whoever sets
 * them first wins. If Skiko were allowed to register a URL stream handler
 * factory first, ours would throw and the block would be silently absent —
 * which is why [NoNetwork.gaps] records the failure and the About screen prints
 * it rather than showing a tick that was not earned.
 */
fun main(args: Array<String>) {
    NoNetwork.install()

    when {
        "--probe" in args -> printProbe()
        "--script" in args -> printScript()
        "--fix-scripts" in args -> printFixScripts()
        // The weekly scheduled task. No window; at most one notification.
        "--checkup" in args -> WeeklyCheckup.run()
        "--tools" in args -> printTools()
        "--scan" in args -> printScan()
        "--netlog" in args -> printNetlog(args.getOrNull(args.indexOf("--netlog") + 1))
        // Dev-only: render the posture dashboard with sample data, so the UI can
        // be seen and iterated without running a real scan.
        "--preview" in args -> previewUi(args)
        // stdio, not a socket. See McpServer: standard output IS the protocol,
        // so nothing else in this branch may print.
        "--mcp" in args -> com.blanktick.desktop.mcp.McpServer().run()
        else -> ui()
    }
}

private fun ui() = application {
    val scope = rememberCoroutineScope()
    val state = remember { AppState(scope) }

    Window(
        // Stop the live sensor before exit so its child PowerShell taps do not
        // outlive the window.
        onCloseRequest = { state.live.stop(); exitApplication() },
        title = "Blanktick",
        // The ad / blanktick.org mark (kelp severed tick on paper) as the window
        // and taskbar icon. Loaded from a bundled resource, which the offline
        // guarantee is unaffected by: resources are not code and the network
        // gate scans only compiled classes.
        icon = painterResource("blanktick-icon-512.png"),
        state = rememberWindowState(
            size = defaultWindowSize(),
            position = WindowPosition(Alignment.Center)
        )
    ) {
        // defaultWindowSize() only floors the INITIAL size; rememberWindowState
        // has no minimum. Verified by dragging the real window to 420x400: the
        // 240dp rail took 57% of the width and "Run the first scan" left the
        // screen entirely. ComposeWindow is a JFrame, and AWT logical units are
        // Compose dp on a DPI-aware JVM (see defaultWindowSize below).
        window.minimumSize = java.awt.Dimension(880, 620)

        // Theme and text size come from Settings, because Compose Desktop reads
        // neither the OS theme preference nor its text-size slider.
        val settings by state.settings.collectAsState()
        val dark = when (settings.theme) {
            Settings.ThemeChoice.SYSTEM -> androidx.compose.foundation.isSystemInDarkTheme()
            Settings.ThemeChoice.LIGHT -> false
            Settings.ThemeChoice.DARK -> true
        }
        BlanktickTheme(darkTheme = dark) {
            androidx.compose.runtime.CompositionLocalProvider(
                androidx.compose.ui.platform.LocalDensity provides
                    androidx.compose.ui.unit.Density(
                        androidx.compose.ui.platform.LocalDensity.current.density,
                        settings.textScale
                    )
            ) {
                BlanktickApp(state)
            }
        }
    }
}

/**
 * A window that fits the screen it opens on.
 *
 * The preferred size is what the layout was designed for, clamped to the
 * desktop's **work area** — the screen minus the taskbar. A fixed 1100x820
 * opens partly underneath the taskbar on a 1080p display at 125% scaling, which
 * is an entirely ordinary setup, and the thing that gets cut off is the primary
 * button.
 *
 * ## Do not "fix" this by dividing by the DPI scale
 *
 * The first version did exactly that and made the window 26% shorter than
 * intended. `GraphicsEnvironment.maximumWindowBounds` is already reported in
 * **logical** units on a DPI-aware JVM: on this 1920x1080 display at 125% it
 * returns 1536x816, not 1920x1080. Compose desktop's `dp` is the same unit —
 * a 1100 dp window measures 1375 physical pixels at 1.25 scale, and
 * 1100 x 1.25 = 1375. So logical AWT units and Compose dp are interchangeable
 * here, and dividing by `scaleY` applies the scale factor a second time.
 *
 * Measured on the development machine: bounds 1536x816, scaleY 1.25. Correct
 * result is 776 dp of usable height; the double-scaled version produced 613.
 *
 * Falls back to the preferred size if the environment is headless or reports
 * nothing sensible — a slightly-too-large window beats no window.
 */
private fun defaultWindowSize(): DpSize {
    val preferred = DpSize(1100.dp, 820.dp)
    val minimum = DpSize(760.dp, 560.dp)

    /** Breathing room so the window is not flush against every screen edge. */
    val margin = 40

    return runCatching {
        val bounds = java.awt.GraphicsEnvironment
            .getLocalGraphicsEnvironment()
            .maximumWindowBounds

        require(bounds.width > 0 && bounds.height > 0)

        DpSize(
            width = minOf(preferred.width, (bounds.width - margin).dp)
                .coerceAtLeast(minimum.width),
            height = minOf(preferred.height, (bounds.height - margin).dp)
                .coerceAtLeast(minimum.height)
        )
    }.getOrDefault(preferred)
}

/**
 * Prints the snapshot Blanktick built, field by field, and exits.
 *
 * This exists so the answer to "what did it actually read off my machine?" is a
 * command rather than a promise. Everything the UI shows is derived from this
 * output and nothing else, so a value that looks wrong on screen can be traced
 * to the exact field that produced it — or to the `null` that means Blanktick never
 * managed to read it.
 *
 * It also makes the not-checkable list debuggable: a field printed as `null`
 * here is a query that returned nothing, which is either an honest limit of the
 * platform or a bug in the collector, and this is how the two are told apart.
 */
private fun printProbe() {
    val collector = DesktopCollector.forCurrentOs()
    if (collector == null) {
        println("Blanktick does not know this operating system: ${System.getProperty("os.name")}")
        return
    }

    val intel = DesktopIntel.load().snapshot(LocalDate.now().toString())
    val snapshot = collector.collect(intel)
    val d = snapshot.desktop

    println("Blanktick probe - ${collector.os.displayName}")
    println("=".repeat(64))
    println("os.build                       ${d?.osBuild}")
    println()
    println("firewallEnabled                ${d?.firewallEnabled}")
    println("firewallProfilesOff            ${d?.firewallProfilesOff}")
    println("antivirusProduct               ${d?.antivirusProduct}")
    println("antivirusRealtimeEnabled       ${d?.antivirusRealtimeEnabled}")
    println("antivirusSignatureAgeDays      ${d?.antivirusSignatureAgeDays}")
    println("appReputationEnabled           ${d?.appReputationEnabled}")
    println("secureBootEnabled              ${d?.secureBootEnabled}")
    println("systemIntegrityProtection      ${d?.systemIntegrityProtectionEnabled}")
    println("automaticUpdatesEnabled        ${d?.automaticUpdatesEnabled}")
    println("pendingSecurityUpdates         ${d?.pendingSecurityUpdates}")
    println("daysSinceLastUpdate            ${d?.daysSinceLastUpdate}")
    println("sessionIsAdministrator         ${d?.sessionIsAdministrator}")
    println("administratorAccounts          ${d?.administratorAccounts}")
    println("passwordlessAccounts           ${d?.passwordlessAccounts}")
    println("guestAccountEnabled            ${d?.guestAccountEnabled}")
    println("lockOnWakeEnabled              ${d?.lockOnWakeEnabled}")
    println("remoteAccessServices           ${d?.remoteAccessServices}")
    println("listeningPorts                 ${d?.listeningPorts?.size ?: "null"} entries")
    println("autoRunEntries                 ${d?.autoRunEntries?.size ?: "null"} entries")
    println("installedPrograms              ${d?.installedPrograms?.size ?: "null"} entries")
    println("autoRunBlockedForRemovable     ${d?.autoRunBlockedForRemovable}")
    println("removableDrives                ${d?.removableDrives?.size ?: "null"} attached")
    d?.removableDrives?.forEach { println("    ${it.letter} ${it.label} encrypted=${it.encrypted}") }
    println("rememberedUsbDevices           ${d?.rememberedUsbDevices?.size ?: "null"}")
    d?.rememberedUsbDevices?.forEach { println("    $it") }
    d?.installedPrograms?.filter { it.userWritableLocation }?.let {
        println("   ...of which user-writable:  ${it.size}  (no publisher: ${it.count { p -> p.publisher.isNullOrBlank() }})")
    }
    d?.autoRunEntries?.forEach {
        println("    ${it.name}  signed=${it.signedByKnownVendor}  @ ${it.location}")
    }
    println()
    println("diskEncrypted                  ${snapshot.diskEncrypted}")
    println("screenLock                     ${snapshot.screenLock}")
    println("screenLockTimeoutSeconds       ${snapshot.screenLockTimeoutSeconds}")
    println("userInstalledCaCerts           ${snapshot.userInstalledCaCerts?.size ?: "null"} entries")
    snapshot.userInstalledCaCerts?.forEach { println("    ${it.subject}") }
    println("dnsServers                     ${snapshot.dnsServers}")
    println("proxy                          ${snapshot.proxy}")
    println()
    println("A field printed as `null` was never read. Blanktick reports those as")
    println("\"not checkable\" and never as a passing check.")
}

/**
 * Prints the exact commands Blanktick runs, and exits.
 *
 * Paste the output into a terminal and compare. A security app that asks to be
 * trusted about privacy should be the easiest thing in the world to check.
 */
/**
 * Where every system tool Blanktick runs actually resolves, and whether that
 * location could have been written by an unprivileged process.
 *
 * ## Why this is a shipped command and not a test
 *
 * The binary-resolution guard is the difference between reading the operating
 * system and reading whatever an attacker put on `PATH`, and it depends on
 * facts that vary by machine: where a distribution puts `ss`, whether
 * `/usr/local/bin` belongs to root or to the logged-in user, whether Homebrew
 * has been near it. Those are not things a unit test on a build machine can
 * answer for someone else's computer.
 *
 * A test proves the guard works where it ran. This proves it works *here*, in
 * one command, for anyone who has the machine — which is the only honest way to
 * back the claim on a platform the author cannot test.
 */
private fun printTools() {
    val os = DesktopCollector.detectOs()
    println("Blanktick tool resolution - " + (os?.name?.lowercase() ?: "unknown OS"))
    println("=".repeat(72))
    println()
    println("A tool that does not resolve is not run at all: the checks that need it")
    println("report as NOT CHECKABLE rather than guessing. That is the safe failure,")
    println("but if something below is missing that you know is installed, the")
    println("trusted-directory list in Shell.kt is wrong for this machine.")
    println()

    val tools = when (os) {
        com.blanktick.core.model.DesktopOs.WINDOWS -> listOf("powershell.exe")
        com.blanktick.core.model.DesktopOs.MACOS -> listOf(
            "sw_vers", "spctl", "csrutil", "fdesetup", "systemsetup", "scutil",
            "defaults", "dscl", "id", "lsof"
        )
        com.blanktick.core.model.DesktopOs.LINUX -> listOf(
            "id", "lsof", "lsblk", "ss", "systemctl", "resolvectl",
            "gsettings", "nft", "ufw", "mokutil"
        )
        null -> emptyList()
    }

    var unresolved = 0
    for (t in tools) {
        val where = com.blanktick.desktop.collect.Shell.resolve(t)
        if (where == null) unresolved++
        println("  %-14s %s".format(t, where ?: "NOT RESOLVED - checks needing it report not checkable"))
    }

    println()
    println("$unresolved of ${tools.size} did not resolve.")
    println()
    println("Every path above must sit in a directory only an administrator can")
    println("write. On macOS and Linux that is verified against the filesystem at")
    println("run time - owner root, not group- or world-writable, all the way up -")
    println("rather than assumed from the path. Confirm with:  ls -ld <dir>")
}

/**
 * Runs a full scan and prints the scored result as text.
 *
 * The same report the dashboard renders, in a form that can be diffed between
 * builds. That is what it is for: a rule added without measuring is how a
 * security tool ends up crying wolf on a healthy machine, and the cheapest way
 * to check is to run every rule against a machine known to be fine and count
 * what fires.
 */
private fun previewUi(args: Array<String>) = application {
    val scope = rememberCoroutineScope()
    val state = remember {
        AppState(scope).apply {
            seedPreview(previewComplete())
            seedTheme(if ("light" in args) Settings.ThemeChoice.LIGHT else Settings.ThemeChoice.DARK)
            seedPrograms(previewPrograms())
            if ("threats" in args) show(Screen.THREATS)
            if ("software" in args) show(Screen.SOFTWARE)
        }
    }
    Window(
        // Stop the live sensor before exit, same as the real window, so the
        // preview harness never orphans a child PowerShell tap.
        onCloseRequest = { state.live.stop(); exitApplication() },
        title = "Blanktick — dashboard preview",
        icon = painterResource("blanktick-icon-512.png"),
        // Clamp to the screen's work area, like the real app, so the title bar
        // (minimise/close) is never pushed off the top of the display.
        state = rememberWindowState(size = defaultWindowSize(), position = WindowPosition(Alignment.Center))
    ) {
        window.minimumSize = java.awt.Dimension(880, 620)
        // The full app shell — nav rail, tabs, the app-wide scrollbar — with the
        // dashboard pre-loaded. Reads the theme from settings exactly like the real
        // ui(), so the Settings → Appearance → Theme control takes effect here too;
        // seeded to Dark above so the preview still opens on the reference look.
        val settings by state.settings.collectAsState()
        val dark = when (settings.theme) {
            Settings.ThemeChoice.SYSTEM -> androidx.compose.foundation.isSystemInDarkTheme()
            Settings.ThemeChoice.LIGHT -> false
            Settings.ThemeChoice.DARK -> true
        }
        BlanktickTheme(darkTheme = dark) {
            // Apply the text-size preference exactly like ui() does, so the
            // Settings → Appearance → Text size control takes effect in the
            // preview too. Without this the control appeared to do nothing.
            androidx.compose.runtime.CompositionLocalProvider(
                androidx.compose.ui.platform.LocalDensity provides
                    androidx.compose.ui.unit.Density(
                        androidx.compose.ui.platform.LocalDensity.current.density,
                        settings.textScale
                    )
            ) {
                BlanktickApp(state)
            }
        }
    }
}

private fun previewComplete(): ScanUiState.Complete {
    fun f(id: String, cat: Category, sev: Severity, title: String, ded: Int) =
        ScoredFinding(
            Finding(id, cat, sev, title, "$title (sample detail).", "Sample remediation for $id."),
            ded, ded.toDouble()
        )
    val findings = listOf(
        f("NET-DNS-001", Category.NETWORK, Severity.MEDIUM, "Name lookups go to an unrecognised server", 9),
        f("DSK-AI-002", Category.APP_HYGIENE, Severity.LOW, "An AI assistant can run commands here through \"mobile\"", 4),
        f("DSK-NET-003", Category.NETWORK, Severity.LOW, "This computer shouts network lookups to whoever is listening", 3),
        f("DSK-MAL-003", Category.APP_HYGIENE, Severity.LOW, "2 programs are running from personal folders, unsigned", 2)
    )
    val categories = listOf(
        CategoryScore(Category.NETWORK, 12, null, 2),
        CategoryScore(Category.APP_HYGIENE, 6, null, 2)
    )
    // The per-rule list is the real shipped rule set, so the policy page the
    // dashboard links to has the same counts as the dashboard, and each sample
    // finding's ruleId resolves to a rule. Hand-written placeholder rules ("a".."g")
    // made the dashboard say 68 and the policy page say 6.
    val failed = findings.map { it.finding.ruleId }.toSet()
    val desktopRules = com.blanktick.core.DefaultRules.ALL.filter { Platform.DESKTOP in it.platforms }
    // Two desktop rules that "wouldn't answer", so both skip reasons are on screen.
    val unobservable = desktopRules.filter { it.id !in failed }.takeLast(2).map { it.id }.toSet()
    val rules = com.blanktick.core.DefaultRules.ALL.map { rule ->
        val onDesktop = Platform.DESKTOP in rule.platforms
        val outcome = when {
            !onDesktop || rule.id in unobservable -> RuleReport.Outcome.NOT_APPLICABLE
            rule.id in failed -> RuleReport.Outcome.FAILED
            else -> RuleReport.Outcome.PASSED
        }
        RuleReport(rule.id, rule.description, outcome, onDesktop, rule.category)
    }
    val ran = rules.count { it.outcome != RuleReport.Outcome.NOT_APPLICABLE }
    val result = ScanResult(
        score = 82, grade = Grade.GOOD, findings = findings, categories = categories,
        checksRun = ran,
        checksPassed = rules.count { it.outcome == RuleReport.Outcome.PASSED },
        checksSkipped = rules.size - ran,
        platform = Platform.DESKTOP,
        intelBundleDate = "2026-09-02", intelStalenessDays = 21, scannedAt = System.currentTimeMillis()
    )
    return ScanUiState.Complete(
        report = ScanReport(result, rules),
        previousScore = null, intelDate = "2026-09-02",
        intelComplete = false, intelSynthetic = true, collectionCaveats = emptyList()
    )
}

/**
 * Sample installed-software list for `--preview`.
 *
 * Chosen so each dashboard tile has something to show: one entry the EOL catalog
 * matches ("Adobe Flash Player" → past security support), one with no publisher
 * in a user-writable location, and one signed app that merely lives in a
 * user-writable place. Not a real inventory — the preview never reads the disk.
 */
private fun previewPrograms(): List<com.blanktick.core.model.InstalledProgram> {
    fun p(
        name: String,
        version: String?,
        publisher: String?,
        userWritable: Boolean = false,
        loc: String? = null
    ) = com.blanktick.core.model.InstalledProgram(name, version, publisher, loc, userWritable)
    return listOf(
        p("Google Chrome", "128.0.6613.120", "Google LLC"),
        p("Mozilla Firefox", "130.0", "Mozilla"),
        p("7-Zip", "24.08", "Igor Pavlov"),
        p("Visual Studio Code", "1.93.1", "Microsoft Corporation"),
        p("Notepad++", "8.6.9", "Notepad++ Team"),
        p("Spotify", "1.2.45", "Spotify AB", userWritable = true, loc = "C:\\Users\\me\\AppData\\Roaming\\Spotify"),
        p("Adobe Flash Player ActiveX", "32.0.0.465", "Adobe", loc = "C:\\Windows\\SysWOW64\\Macromed\\Flash"),
        p("coolutility", "1.0", null, userWritable = true, loc = "C:\\Users\\me\\AppData\\Local\\coolutility")
    )
}

private fun printNetlog(path: String?) {
    if (path.isNullOrBlank()) {
        println("Usage: Blanktick --netlog <file.csv>")
        println("Where <file.csv> is a Wireshark export: File -> Export Packet Dissections -> As CSV.")
        println("Blanktick reads that file. It captures nothing and opens no socket.")
        return
    }
    val file = java.io.File(path)
    if (!file.isFile) {
        println("No such file: $path")
        return
    }
    // The bundled blocklist is offline; cross-referencing the capture's DNS
    // names against it sends nothing.
    val blocklist = runCatching { DesktopIntel.load().domainBlocklist() }.getOrNull()
    val packets = com.blanktick.core.analysis.CaptureAnalysis.parse(file.readText())
    val report = com.blanktick.core.analysis.CaptureAnalysis.analyze(packets, blocklist)
    print(com.blanktick.core.analysis.CaptureAnalysis.render(report))
}

private fun printScan() {
    val collector = DesktopCollector.forCurrentOs()
    if (collector == null) {
        println("Blanktick does not know this operating system: ${System.getProperty("os.name")}")
        return
    }

    val loaded = DesktopIntel.load()
    val intel = loaded.snapshot(LocalDate.now().toString())
    val snapshot = collector.collect(intel)
    val report = com.blanktick.core.BlanktickScanner().scan(snapshot)
    val result = report.result

    // Record to the searchable history — a no-op unless the user opted in
    // (keepHistory). Never store an unfinished collection: a scan that could
    // not read the machine must not become a stored "all clear" a later query
    // would trust. Same reason the score is suppressed below.
    if (snapshot.desktop?.collectionCompleted != false) ScanHistory.record(report)

    println("Blanktick scan - ${collector.os.displayName}")
    println("=".repeat(72))
    // Which corpora are actually bundled. A check that reports "not performed"
    // because a table is missing looks identical to one the machine could not
    // answer, and telling those apart is the difference between a bug and a
    // build choice.
    println("intel bundle     built ${loaded.manifest?.builtOn ?: "(absent)"}" +
        (if (loaded.manifest?.synthetic == true) "  SYNTHETIC" else "") +
        "  malware hashes: " + (loaded.manifest?.malwareCount ?: 0) +
        "  lookup: " + (if (intel.isKnownMalware != null) "available" else "NOT LOADED"))

    // How much of the machine the hash check actually reached. "Not performed"
    // because nothing could be hashed and "not performed" because no corpus is
    // bundled are different answers, and both are different from "nothing
    // found".
    snapshot.desktop?.let { d ->
        val all = d.autoRunEntries.orEmpty()
        // An entry whose command names no program has nothing to hash: listed
        // apart, never counted as a file that could not be scanned.
        val noProgram = all.filter { it.hasProgramFile == false }
        val auto = all - noProgram.toSet()
        val procs = d.runningProcesses.orEmpty()
        println("hash check       " +
            auto.count { it.sha256 != null } + "/" + auto.size + " startup entries" +
            (if (noProgram.isEmpty()) "" else " (+${noProgram.size} with no program file)") + ", " +
            procs.count { it.sha256 != null } + "/" + procs.size + " processes hashed; " +
            (auto.count { it.matchesKnownMalware != null } +
                procs.count { it.matchesKnownMalware != null }) + " compared against the corpus")
        val asked = auto.count { it.antivirusVerdict != null } + procs.count { it.antivirusVerdict != null }
        println("antivirus check  " + (if (asked == 0) "not available (no scanner Blanktick could ask)"
            else "$asked files submitted to the installed scanner, read-only; " +
                (auto.count { it.antivirusVerdict == "threat" } +
                    procs.count { it.antivirusVerdict == "threat" }) + " flagged" +
                (d.antivirusUnscanned?.takeIf { it > 0 }?.let { "; $it NOT reached (time budget)" } ?: "")))
    }
    // A score is a percentage of deductions from a hundred. With two checks out
    // of sixty-three actually performed it is not a low number or a high one,
    // it is meaningless — and it renders as 100/100 STRONG, which is the single
    // most reassuring thing this app could possibly say about a machine it
    // failed to examine. Seen for real when the probe overran its timeout.
    //
    // CollectionReport.scoreWithheld is the SAME threshold the GUI uses, so the
    // CLI and the dashboard can no longer disagree about whether a score is
    // trustworthy (the CLI used to check only collectionCompleted and would show
    // a score the GUI withheld for truncation or an unread persistence source).
    if (CollectionReport.scoreWithheld(snapshot.desktop)) {
        println("score            NOT SHOWN — the collection did not finish, so any number here")
        println("                 would describe how little was read, not this computer.")
    } else {
        println("score            ${result.score}/100   grade ${result.grade}")
    }
    println("checks run       ${result.checksRun}")
    // Two different things, kept apart: "does not apply" is a verified answer
    // (wrong device type, Home edition, nothing plugged in); "not checkable" is
    // only what this machine genuinely would not say.
    println("not checkable    ${report.skippedUnobservable.size}  (this machine would not say)")
    println("does not apply   ${report.skippedWrongPlatform.size}  (wrong device type, or verified nothing to check)")
    println("findings         ${result.actionableFindings.size}")
    println()

    result.actionableFindings
        .sortedBy { it.finding.severity.ordinal }
        .forEach { s ->
            val f = s.finding
            println("[%-8s] -%-3d %-14s %s".format(f.severity, s.deduction, f.ruleId, f.title))
        }

    println()
    println("--- checks that could not be performed ---")
    if (report.skippedUnobservable.isEmpty()) println("  (none)")
    report.skippedUnobservable.forEach { println("  ${it.ruleId}  ${it.description}") }

    // Only the ones that said WHY (a verified does-not-apply); plain wrong-platform
    // rules (Android/iPhone-only) are not worth listing on a desktop.
    val explained = report.skippedWrongPlatform.filter { it.notApplicableReason != null }
    if (explained.isNotEmpty()) {
        println()
        println("--- checks that do not apply to this computer ---")
        explained.forEach { println("  ${it.ruleId}  ${it.description}\n      ${it.notApplicableReason}") }
    }
}

/** Every fix in the catalog with its exact scripts, for review before trusting any of them. */
private fun printFixScripts() {
    println(com.blanktick.desktop.remediate.FixScripts.prelude)
    for (f in com.blanktick.desktop.remediate.FixCatalog.all) {
        println("# " + "=".repeat(76))
        println("# " + f.id + "  (" + f.ruleId + (f.subjects?.let { " " + it.joinToString("/") } ?: "") + ")  " + f.title)
        println("# " + f.whatChanges)
        f.sideEffects?.let { println("# side effects: " + it) }
        println("# ---- apply")
        println(com.blanktick.desktop.remediate.FixScripts.resource(f.script + ".apply.ps1").orEmpty())
        if (f.reversible && f.mode == com.blanktick.desktop.remediate.FixMode.AUTOMATIC) {
            println("# ---- undo")
            println(com.blanktick.desktop.remediate.FixScripts.resource(f.script + ".undo.ps1").orEmpty())
        }
    }
}

private fun printScript() {
    when (DesktopCollector.detectOs()) {
        com.blanktick.core.model.DesktopOs.WINDOWS ->
            println(com.blanktick.desktop.collect.WindowsProbe.SCRIPT)
        else ->
            println(
                "The macOS and Linux collectors call individual command-line tools rather " +
                    "than one script; read MacCollector.kt / LinuxCollector.kt."
            )
    }
}
