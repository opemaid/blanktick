package com.blanktick.desktop.collect

import com.blanktick.core.analysis.DisplaySafe
import com.blanktick.core.model.AiFacts
import com.blanktick.core.model.AntivirusPosture
import com.blanktick.core.model.AutoRunEntry
import com.blanktick.core.model.BrowserExtension
import com.blanktick.core.model.CaCertificate
import com.blanktick.core.model.DesktopFacts
import com.blanktick.core.model.DesktopOs
import com.blanktick.core.model.HardeningFacts
import com.blanktick.core.model.InstalledProgram
import com.blanktick.core.model.CredentialBearingFile
import com.blanktick.core.model.ListeningPort
import com.blanktick.core.model.GuardedBot
import com.blanktick.core.model.McpServer
import com.blanktick.core.model.ProcessImage
import com.blanktick.core.model.RemoteAccessService
import com.blanktick.core.model.RemovableDrive
import com.blanktick.core.model.ScreenLock
import com.blanktick.core.model.HostsEntry
import com.blanktick.core.model.NearbyWifi
import com.blanktick.core.model.WifiSecurity
import com.blanktick.core.model.WifiSnapshot

/**
 * Reads Windows 10/11 security posture.
 *
 * ## One script, not twenty-five
 *
 * Everything below comes from a single PowerShell run (see [WindowsProbe]) that
 * emits `key=value` lines. The first version made one call per question and
 * took minutes; this takes seconds. It also means the entire set of commands
 * Blanktick runs on your machine is one readable block of text you can paste into a
 * terminal and compare against what the app showed you.
 *
 * ## Everything here is unprivileged
 *
 * Blanktick does not ask for elevation and must work as a standard user. That shaped
 * several of the queries: Secure Boot is read from the registry rather than via
 * `Confirm-SecureBootUEFI` (which needs rights we do not have), and BitLocker
 * status comes from the shell property rather than `Get-BitLockerVolume` (same
 * reason). Where no unprivileged route exists, the value is `null` and the rule
 * reports *not checkable* — which is better than an app that demands
 * administrator rights in order to tell you not to run as administrator.
 *
 * ## Why PowerShell rather than JNA
 *
 * A native binding would be faster and would not spawn a process. It would also
 * mean shipping an opaque binary inside a security app whose whole pitch is
 * auditability. Text you can read and re-run beats milliseconds.
 */
internal class WindowsCollector internal constructor(
    private val probeOverride: Map<String, List<String>>?
) : PlatformCollector {

    /** Production constructor: the probe runs PowerShell for real. */
    constructor() : this(null)

    override val os = DesktopOs.WINDOWS

    /**
     * Answers, collected once and reused.
     *
     * [PlatformCollector] exposes several accessors that the caller invokes
     * separately; without this they would each re-run the probe. A test may
     * supply a canned map via [withProbe] so the key=value → [DesktopFacts]
     * parsing can be exercised offline, with no PowerShell.
     */
    private val probe: Map<String, List<String>> by lazy {
        probeOverride ?: Shell.powershellKeyValues(WindowsProbe.SCRIPT)
    }

    /**
     * Set for the duration of one [collect] call so the hash lookups below can
     * reach the bundled table without every private helper taking a parameter.
     */
    private var knownMalware: ((String) -> Boolean?)? = null

    /** Set for the duration of [collect] so the driver sweep can confirm a hash. */
    private var vulnerableDriver: ((String) -> Boolean?)? = null

    /**
     * Resolves one file hash against the bundled corpus.
     *
     * `null` when there is no corpus, when the file could not be hashed, or
     * when the table says nothing — three different reasons that all mean the
     * same thing to a rule: this was not checked. Only a positive match is ever
     * `true`, because the one output this feature must never produce by
     * accident is an accusation.
     */
    /**
     * Verdicts from the scanner already installed, keyed by file path.
     *
     * Built once per collect: the probe emits one row per file it asked about,
     * and both the autorun and process parsers look their own paths up here.
     */
    private val antivirusVerdicts: Map<String, String> by lazy {
        all("avscan").orEmpty().mapNotNull { row ->
            val f = row.split('	')
            val path = f.getOrNull(0)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            val verdict = f.getOrNull(1)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            path.lowercase() to verdict
        }.toMap()
    }

    private fun verdictFor(path: String?): String? =
        path?.trim()?.lowercase()?.let { antivirusVerdicts[it] }

    private fun matchesKnownMalware(sha256: String?): Boolean? {
        val hash = sha256?.trim()?.lowercase()?.takeIf { it.length == 64 } ?: return null
        return knownMalware?.invoke(hash)
    }

    /**
     * Loaded drivers whose hash the bundled LOLDrivers corpus confirms as
     * known-vulnerable. The probe hashes every loaded driver; this keeps only
     * the matches, by hash — so a renamed copy of a vulnerable driver is still
     * caught and a benign file is never reported on a name coincidence.
     *
     * `null` when the sweep did not complete (no sentinel) or no corpus is
     * bundled to confirm against — reported as *not checkable*, never as a pass.
     */
    private fun vulnerableDrivers(): List<String>? {
        if (one("driver.enumerated") == null) return null
        val confirm = vulnerableDriver ?: return null
        return all("driver.loaded").orEmpty().mapNotNull { row ->
            val parts = row.split('\t')
            if (parts.size != 2) return@mapNotNull null
            val hash = parts[1].trim().lowercase().takeIf { it.length == 64 } ?: return@mapNotNull null
            if (confirm(hash) == true) DisplaySafe.label(parts[0]) else null
        }.distinct()
    }

    private fun one(key: String): String? = probe[key]?.firstOrNull()
    private fun all(key: String): List<String>? = probe[key]
    private fun bool(key: String): Boolean? = Shell.parseBoolean(one(key))
    private fun int(key: String): Int? = one(key)?.toIntOrNull()

    override fun osBuild(): String? = one("os.build")

    override fun collect(intel: DesktopIntelSnapshot): DesktopFacts {
        knownMalware = intel.isKnownMalware
        vulnerableDriver = intel.isVulnerableDriver
        // The sentinel, not the row count, decides whether this is an answer.
        // Two profiles enumerated and both enabled is not "the firewall is on"
        // -- Windows has three, and the one that failed to read is exactly the
        // one worth knowing about.
        val profiles = if (one("fw.enumerated") == null) emptyList() else all("fw.profile").orEmpty()
            .mapNotNull { row ->
                val parts = row.split('\t')
                if (parts.size != 2) return@mapNotNull null
                val enabled = Shell.parseBoolean(parts[1]) ?: return@mapNotNull null
                parts[0] to enabled
            }

        return DesktopFacts(
            os = os,
            osBuild = osBuild(),
            onWifi = onWifi(),
            antivirusUnscanned = int("avscan.unscanned"),
            networkConnected = networkConnected(),
            routerMacSharedWith = routerMacSharedWith(),
            gatewayFirstSeen = routerVerdict?.firstSeen,
            hostsEntries = hostsEntries(),
            nearbyWifi = nearbyWifi(),
            autoProxyConfigUrl = one("proxy.pac") ?: one("proxy.pacMachine"),
            proxySettingsRead = bool("proxy.settingsRead"),

            // Absent profile list means the query failed, not that there is no
            // firewall. Both fields stay null and DSK-FW-001 says so.
            firewallEnabled = if (profiles.isEmpty()) null else profiles.all { it.second },
            firewallProfilesOff = if (profiles.isEmpty()) null
            else profiles.filterNot { it.second }.map { it.first },

            antivirusProduct = antivirusProduct(),
            antivirusRealtimeEnabled = antivirusRealtime(),
            antivirusSignatureAgeDays = int("av.signatureAgeDays"),
            appReputationEnabled = smartScreenEnabled(),

            secureBootEnabled = secureBootEnabled(),
            systemIntegrityProtectionEnabled = null,   // a macOS concept

            automaticUpdatesEnabled = automaticUpdatesEnabled(),
            // Deliberately null, and this is the one place the offline promise
            // costs a real check. Enumerating pending Windows updates means
            // calling the Windows Update Agent, which contacts Microsoft. That
            // is a network operation, so Blanktick does not do it, and reports the
            // check as not performed rather than as "nothing pending".
            // No longer permanently null. The Windows Update Agent keeps a local
            // catalogue of what it already knows applies here, and searching it
            // with Online = false opens no connection -- so the answer changes
            // from "we will not ask" to what the machine already knows.
            pendingSecurityUpdates = if (one("update.pendingRead") == null) null
            else int("update.pendingCount"),
            daysSinceLastUpdate = int("update.daysSinceLast"),

            sessionIsAdministrator = bool("acct.sessionIsAdmin"),
            // Get-LocalGroupMember throws mid-enumeration on Azure AD members.
            // Without the sentinel a truncated list reads as the whole group.
            administratorAccounts = if (one("acct.adminEnumerated") == null) null else all("acct.admin").orEmpty(),
            passwordlessAccounts = passwordlessAccounts(),
            guestAccountEnabled = bool("acct.guestEnabled"),
            lockOnWakeEnabled = lockOnWakeEnabled(),

            remoteAccessServices = remoteAccessServices(),
            listeningPorts = listeningPorts(),
            reachableFromNetwork = reachableFromNetwork(),
            listeningPortsUnattributed = int("reachable.unattributed"),
            machineAddedRootCerts = machineAddedRootCerts(),

            autoRunEntries = autoRunEntries(),
            autoRunSourcesUnread = if (all("autorun.read").isNullOrEmpty()) null
            else all("autorun.failed").orEmpty(),
            // Registry names are attacker-choosable text headed for the screen.
            autoRunKeysUnread = if (all("autorun.read").isNullOrEmpty()) null
            else all("autorun.denied").orEmpty().map { DisplaySafe.label(it) }.distinct(),
            installedPrograms = installedPrograms(),
            vulnerableDriversLoaded = vulnerableDrivers(),
            browserExtensions = browserExtensions(),
            // An empty list means every browser profile that exists was read;
            // null means none were found. Mirrors the autorun coverage pattern.
            browserExtensionsUnread = if (one("browser.ext.read") == null) null
            else all("browser.ext.unread").orEmpty().map { DisplaySafe.label(it) }.distinct(),

            autoRunBlockedForRemovable = bool("usb.autorunBlocked"),
            removableDrives = removableDrives(),
            rememberedUsbDevices = all("usbdevice")?.map { DisplaySafe.label(it) }?.distinct()?.sorted(),

            runningProcesses = runningProcesses(),
            processesWithUnreadablePath = int("process.pathUnreadable"),
            // Emitted against a file every Windows machine has. Without it,
            // "nothing matched the malware list" and "hashing silently returned
            // nothing" are the same output.
            fileHashingWorks = one("hash.selfTest")?.let { it.length == 64 },
            ai = aiFacts(),
            hardening = hardening(),
            antivirusPosture = antivirusPosture(),

            // Emitted as the probe's last line. Absent means it did not get
            // there, and every fact above is however far it happened to reach.
            collectionCompleted = probe.isNotEmpty() && one("probe.complete") != null,
            collectionTruncated = Shell.lastRunTruncated,
            probeLanguageMode = one("ps.languageMode")
        )
    }

    // ------------------------------------------------------------- defender

    private fun antivirusProduct(): String? =
        one("av.registered") ?: one("av.defenderPresent")?.let { "Microsoft Defender" }

    /**
     * Real-time protection state.
     *
     * When a third-party suite is installed, Defender stands down and
     * `Get-MpComputerStatus` reports real-time protection as off. Presenting
     * that as "you have no protection" would be wrong and alarming, so an
     * active non-Microsoft product yields `null` here — Security Center does not
     * expose the third party's own state, and we do not invent one.
     */
    private fun antivirusRealtime(): Boolean? {
        val registered = one("av.registered")
        val thirdParty = registered != null &&
            !registered.startsWith("Windows Defender") &&
            !registered.startsWith("Microsoft Defender")
        return if (thirdParty) null else bool("av.realtimeEnabled")
    }

    /**
     * SmartScreen for downloaded programs.
     *
     * Policy wins where present; the Explorer value is the per-user setting.
     * Absent from both is the shipping default (on). That used to be
     * indistinguishable from a failed read, so a stock Windows 11 machine
     * reported not-checkable. The probe now also records that the two keys
     * were themselves readable (`smartscreen.keyRead` / `.policyKeyRead`): a
     * readable key with no value is a verified default, not a guess. A key that
     * could not be read still returns `null`.
     */
    private fun smartScreenEnabled(): Boolean? {
        one("smartscreen.policy")?.let { return it != "0" }
        return when (one("smartscreen.explorer")?.lowercase()) {
            "off" -> false
            "warn", "requireadmin", "prompt", "block" -> true
            null -> if (bool("smartscreen.keyRead") == true && bool("smartscreen.policyKeyRead") == true) true else null
            else -> null
        }
    }

    /** `UEFISecureBootEnabled`: 1 on, 0 off. Readable without elevation. */
    private fun secureBootEnabled(): Boolean? = when (one("secureboot.enabled")) {
        "1" -> true
        "0" -> false
        else -> null
    }

    // -------------------------------------------------------------- updates

    /**
     * Whether Windows Update installs on its own.
     *
     * Two independent ways people switch it off: the `NoAutoUpdate` policy, and
     * disabling the service outright. The second is invisible in the first, so
     * both are checked.
     */
    private fun automaticUpdatesEnabled(): Boolean? {
        if (one("update.serviceStartType")?.equals("Disabled", ignoreCase = true) == true) return false
        val policy = one("update.noAutoUpdate")
        if (policy != null) return policy != "1"
        // No policy set and the service is not disabled: updates are automatic.
        // Only claimed when the service state was actually readable.
        return one("update.serviceStartType")?.let { true }
    }

    // ------------------------------------------------------------- accounts

    /**
     * Enabled local accounts that can sign in with no password.
     *
     * An empty result here is a real answer, not a missing one — but only if the
     * enumeration itself worked. `acct.userCount` is emitted so the two can be
     * told apart: no count means `Get-LocalUser` failed (a domain-joined machine
     * may refuse it), and this returns `null` rather than "none found".
     */
    private fun passwordlessAccounts(): List<String>? {
        if (one("acct.userCount") == null) return null
        return all("acct.passwordless").orEmpty()
    }

    /**
     * Whether waking the screen asks for a password.
     *
     * Windows 11's "require sign-in on wake" is the CONSOLELOCK power setting.
     * It is hidden from `powercfg /q` but `powercfg /qh` reads it without
     * elevation (verified 2026-10-30 on 26200) — the earlier belief that it was
     * unreadable is why this used to report not checkable. Both power sources
     * must require it: a laptop that skips the password on AC is unlocked
     * exactly when it sits on a desk. Falls back to the screensaver settings.
     * Still never guesses: no reading at all returns `null`.
     */
    private fun lockOnWakeEnabled(): Boolean? {
        val ac = one("power.CONSOLELOCK.ac")?.toLongOrNull()
        val dc = one("power.CONSOLELOCK.dc")?.toLongOrNull()
        if (ac != null) {
            val onBattery = bool("power.hasBattery") == true
            return ac != 0L && (!onBattery || dc == null || dc != 0L)
        }
        val active = one("lock.screenSaverActive")
        if (active == null || active == "0") return null
        val secure = one("lock.screenSaverIsSecure") ?: return null
        return secure == "1"
    }

    // -------------------------------------------------------- remote access

    private fun remoteAccessServices(): List<RemoteAccessService>? {
        val rdpDenied = one("rdp.denyConnections") ?: return null
        val nla = one("rdp.userAuthentication")?.let { it == "1" }
        val sshStatus = one("ssh.status")

        return buildList {
            add(
                RemoteAccessService(
                    name = "Remote Desktop",
                    enabled = rdpDenied == "0",
                    port = 3389,
                    hardened = nla
                )
            )
            if (sshStatus != null) {
                add(
                    RemoteAccessService(
                        name = "OpenSSH Server",
                        enabled = sshStatus.equals("Running", ignoreCase = true),
                        port = 22
                    )
                )
            }
        }
    }

    /**
     * Sockets in LISTEN state.
     *
     * Reads the same kernel table `netstat` prints. Nothing is connected to, and
     * the desktop build has no code path that could — `assertNoNetworkBytecode`
     * fails the build if one ever appears.
     */
    private fun listeningPorts(): List<ListeningPort>? {
        // An empty port table is a real and good answer; a failed read is not.
        if (one("port.enumerated") == null) return null
        return all("port").orEmpty().mapNotNull { row ->
        val parts = row.split('\t')
        if (parts.size < 2) return@mapNotNull null
        val port = parts[1].toIntOrNull() ?: return@mapNotNull null
        ListeningPort(
            address = parts[0],
            port = port,
            process = parts.getOrNull(2)?.takeIf { it.isNotBlank() }
        )
        }
    }

    /**
     * Listening sockets an inbound firewall rule actually permits.
     *
     * Joined on the PROGRAM rather than the port, which is how Windows firewall
     * rules are written: 254 inbound allow rules on the development machine,
     * only 72 naming a specific program, and almost all of them with
     * `LocalPort=Any`. Joining on port concludes everything is allowed.
     */
    private fun reachableFromNetwork(): List<ListeningPort>? {
        if (one("reachable.enumerated") == null) return null
        return all("reachable").orEmpty().mapNotNull { row ->
            val f = row.split('	')
            val port = f.getOrNull(0)?.trim()?.toIntOrNull() ?: return@mapNotNull null
            ListeningPort(
                address = "0.0.0.0",
                port = port,
                process = f.getOrNull(1)?.trim()?.takeIf { it.isNotBlank() }
                    ?.substringAfterLast('\\')?.let { DisplaySafe.label(it) }
            )
        }
    }

    /** Machine-wide roots Windows did not deliver and policy did not deploy. */
    private fun machineAddedRootCerts(): List<CaCertificate>? {
        if (one("machinecert.enumerated") == null) return null
        return all("machinecert").orEmpty().mapNotNull { row ->
            val f = row.split('	')
            val subject = f.getOrNull(0)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            CaCertificate(
                subject = DisplaySafe.label(subject),
                issuer = DisplaySafe.label(f.getOrNull(1)?.trim().orEmpty()),
                sha256 = f.getOrNull(2)?.trim().orEmpty()
            )
        }
    }

    // ---------------------------------------------------------- persistence

    /**
     * Programs that start themselves, from every mechanism that can be read
     * without elevation.
     *
     * ## What changed, and why the old comment here was the bug
     *
     * This used to read four locations -- two Run keys, two Startup folders --
     * under a comment stating that services and scheduled tasks "need elevation
     * to enumerate reliably" and that a partial sweep presented as complete was
     * the kind of half-truth this app exists to avoid.
     *
     * The second half of that was right and the first half was false. Measured
     * in a plain non-elevated session: `Get-ScheduledTask` returned all 210
     * tasks and `Win32_Service` all 306. So the app was performing exactly the
     * partial sweep its own comment warned against, and the justification for
     * doing so did not survive being tested.
     *
     * Concretely, on the development machine: 9 entries shown, 39 more sitting
     * in places never looked at -- 20 third-party scheduled tasks, 15
     * auto-start services outside system32, 2 RunOnce values, and Winlogon's
     * `Shell` and `Userinit`. Scheduled tasks are where commodity malware
     * actually persists now, for the same reason burglars stopped trying the
     * front door.
     *
     * Still not everything: WMI event subscriptions and COM hijacks are not
     * read, and the finding says "starts automatically", never "this is
     * everything that does".
     */
    private val selfExe: String? = com.blanktick.desktop.WeeklyCheckup.installedExe()

    private fun autoRunEntries(): List<AutoRunEntry>? {
        // At least one source has to have worked. Rows from the sources that
        // did are kept even when another failed; which ones failed is reported
        // separately in autoRunSourcesUnread rather than folded into silence.
        if (all("autorun.read").isNullOrEmpty()) return null
        return all("autorun").orEmpty().mapNotNull { row ->
            val parts = row.split('	')
            if (parts.size < 2 || parts[0].isBlank()) return@mapNotNull null
            AutoRunEntry(
                // Attacker-chosen text on its way to a screen. A right-to-left
                // override here reverses how the rest of the row reads.
                name = DisplaySafe.label(parts[0]),
                location = parts[1],
                command = parts.getOrNull(2)?.takeIf { it.isNotBlank() }?.take(200),
                // "Valid" / "NotSigned" / anything else. Only a positive "NotSigned"
                // becomes false; an unverifiable path stays null, and DSK-AUTO-001
                // ignores nulls rather than accusing a legitimate tool.
                signedByKnownVendor = when {
                    // A binary inside an MSIX/Store package carries no
                    // Authenticode signature of its own -- the PACKAGE is
                    // signed, and Windows verifies it at install time. Reading
                    // "NotSigned" off one of these and calling it unsigned
                    // would accuse every Store app on the machine, starting
                    // with Intel's own graphics service on this one. We cannot
                    // verify the package signature from here, so the honest
                    // answer is that this route cannot tell -- null, not false.
                    parts.getOrNull(2)?.contains(WINDOWS_APPS, ignoreCase = true) == true -> null
                    // Blanktick's own weekly check-up task launches this very
                    // program. The MSI build is not code-signed, so without this
                    // the app would report its own task as an unsigned start-up
                    // entry. Only an exact match on the running Blanktick.exe;
                    // "cannot tell" (null), never a vouched-for "signed".
                    selfExe != null && parts.getOrNull(8)?.equals(selfExe, ignoreCase = true) == true -> null
                    else -> when (parts.getOrNull(3)) {
                        "Valid" -> true
                        "NotSigned", "HashMismatch" -> false
                        else -> null
                    }
                },
                kind = parts.getOrNull(4)?.takeIf { it.isNotBlank() },
                usesSystemBinary = parts.getOrNull(5)?.let { it.equals("True", ignoreCase = true) },
                downloadedFromInternet = parts.getOrNull(6)?.let { it.equals("True", ignoreCase = true) },
                sha256 = parts.getOrNull(7)?.trim()?.takeIf { it.length == 64 },
                hasProgramFile = parts.getOrNull(8)?.isNotBlank() ?: false,
                matchesKnownMalware = matchesKnownMalware(parts.getOrNull(7)),
                // Keyed on the RESOLVED executable (field 8), not the command
                // line: the command may carry arguments and quoting, and the
                // scanner was handed the resolved path.
                antivirusVerdict = verdictFor(parts.getOrNull(8))
            )
        }
    }

    /**
     * Programs running right now that are worth a second look.
     *
     * Only masquerading processes and those running from user-writable folders
     * are collected. An inventory of the several hundred processes a Windows
     * machine runs is not information, and the two questions worth asking
     * without a malware corpus — is it pretending to be a system binary, and
     * did it come from a folder anyone can write to — are answerable from that
     * subset alone.
     */
    private fun runningProcesses(): List<ProcessImage>? {
        if (one("process.enumerated") == null) return null
        return all("process").orEmpty().mapNotNull { row ->
            val f = row.split('	')
            val name = f.getOrNull(0)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            val path = f.getOrNull(1)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            ProcessImage(
                name = DisplaySafe.label(name),
                path = path,
                signatureStatus = f.getOrNull(2)?.trim()?.takeIf { it.isNotBlank() },
                masqueradingAs = f.getOrNull(3)?.trim()?.takeIf { it.isNotBlank() },
                downloadedFromInternet = f.getOrNull(4)?.trim()?.equals("True", ignoreCase = true),
                sha256 = f.getOrNull(5)?.trim()?.takeIf { it.length == 64 },
                matchesKnownMalware = matchesKnownMalware(f.getOrNull(5)),
                antivirusVerdict = verdictFor(f.getOrNull(1))
            )
        }
    }

    /**
     * Tools granted to a language model, and Windows' own AI features.
     *
     * `null` until the config files have been looked at, so "no MCP servers
     * configured" stays distinguishable from "the files were never read".
     */
    private fun aiFacts(): AiFacts? {
        if (one("ai.configsRead") == null) return null
        return AiFacts(
            mcpServers = all("ai.mcpServer").orEmpty().mapNotNull { row ->
                val f = row.split('	')
                val name = f.getOrNull(0)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                McpServer(
                    name = DisplaySafe.label(name),
                    launcher = f.getOrNull(1)?.trim()?.takeIf { it.isNotBlank() }
                        ?.let { DisplaySafe.label(it) },
                    configFile = f.getOrNull(2)?.trim().orEmpty()
                )
            },
            configsWithCredentials = all("ai.configSecrets").orEmpty().mapNotNull { row ->
                val f = row.split('	')
                val path = f.getOrNull(0)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                CredentialBearingFile(path, f.getOrNull(1)?.trim()?.toIntOrNull() ?: 1)
            },
            recallDisabled = bool("ai.recallDisabled"),
            recallStorePresent = bool("ai.recallStorePresent"),
            recallArtifactCount = int("ai.recallArtifacts"),
            guardedBots = if (one("ai.guardRead") == null) null else all("ai.guardBot").orEmpty().mapNotNull { row ->
                val f = row.split('\t')
                val name = f.getOrNull(0)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                GuardedBot(
                    name = DisplaySafe.label(name),
                    mode = f.getOrNull(1)?.trim()?.lowercase()?.takeIf { it == "block" || it == "monitor" } ?: "block",
                    lastSeen = f.getOrNull(2)?.trim()?.takeIf { it.isNotBlank() },
                    blockedLast7Days = f.getOrNull(3)?.trim()?.toIntOrNull() ?: 0,
                    flaggedLast7Days = f.getOrNull(4)?.trim()?.toIntOrNull() ?: 0,
                    logBrokenAtLine = f.getOrNull(5)?.trim()?.toIntOrNull() ?: 0,
                    guardVersion = f.getOrNull(6)?.trim()?.takeIf { it.isNotBlank() },
                    program = f.getOrNull(7)?.trim()?.takeIf { it.isNotBlank() }?.let { DisplaySafe.label(it) },
                    detector = f.getOrNull(8)?.trim()?.takeIf { it.isNotBlank() }?.let { DisplaySafe.label(it) },
                    selfTestCatchRate = f.getOrNull(9)?.trim()?.toDoubleOrNull(),
                    selfTestFalseAlarmRate = f.getOrNull(10)?.trim()?.toDoubleOrNull(),
                    selfTestTime = f.getOrNull(11)?.trim()?.takeIf { it.isNotBlank() },
                    toolsChanged = f.getOrNull(12)?.trim()?.toIntOrNull() ?: 0,
                    toolsPoisoned = f.getOrNull(13)?.trim()?.toIntOrNull() ?: 0,
                    toolPolicy = f.getOrNull(14)?.trim().equals("True", ignoreCase = true)
                )
            },
            unsafeModelFiles = modelScan?.unsafe,
            modelFilesScanned = modelScan?.scanned,
            aiApps = if (one("ai.appsRead") == null) null
                else all("ai.app").orEmpty().map { DisplaySafe.label(it.trim()) }.filter { it.isNotBlank() }.distinct().sorted(),
            changedMcpServers = mcpChanges(
                all("ai.mcpServer").orEmpty().mapNotNull { row ->
                    val f = row.split('\t')
                    val name = f.getOrNull(0)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                    val fp = f.getOrNull(3)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                    "${f.getOrNull(2)?.trim().orEmpty()}|$name" to fp
                }.toMap()
            )?.map { DisplaySafe.label(it.substringAfterLast('|')) }
        )
    }

    // ------------------------------------------------------------- hardening

    /**
     * Settings that decide how far an attacker gets after arriving.
     *
     * ## Absence means different things in different rows, and that is the work
     *
     * Three of these are absent from the registry on a perfectly healthy
     * machine, and absence does **not** carry the same meaning in each:
     *
     * - `WDigest` absent means **off**. Microsoft changed the default in 2014,
     *   so the key is only written when someone re-enables plaintext credential
     *   caching. Absence is a pass.
     * - `SMB1` absent means **off**, same reasoning.
     * - `LLMNR` absent means **on**. Disabling it requires writing the policy,
     *   so the missing key is the insecure state, not the safe one.
     *
     * Treating all three the same way would either accuse every machine alive
     * or quietly reassure about the one that is actually exposed. This is the
     * same asymmetry the AutoRun policy has, and it is why each of these is
     * resolved here rather than by a generic "absent means secure" helper.
     */
    private fun hardening(): HardeningFacts? {
        if (one("hard.settingsRead") == null) return null
        return HardeningFacts(
            uacEnabled = one("hard.enableLua")?.let { it == "1" },
            // 0 = elevate silently, with no prompt at all.
            uacPromptsForElevation = one("hard.consentPrompt")?.let { it != "0" },
            // 0, 1 and 2 are all "protected"; only an absent value is unknown.
            lsaProtected = one("hard.runAsPPL")?.let { it != "0" },
            plaintextCredentialsInMemory = one("hard.wdigest")?.let { it == "1" } ?: false,
            smb1Enabled = one("hard.smb1")?.let { it == "1" } ?: false,
            // Absent = enabled. The inverse of the two above.
            llmnrEnabled = one("hard.llmnr")?.let { it != "0" } ?: true,
            powerShellV2Available = Shell.parseBoolean(one("hard.psV2Present")),
            autoLogonEnabled = one("hard.autoAdminLogon")?.let { it == "1" } ?: false,
            autoLogonPasswordStored = Shell.parseBoolean(one("hard.autoLogonPasswordStored")),
            remoteManagementRunning = one("hard.winrmStatus")?.equals("Running", true),
            remoteRegistryRunning = one("hard.remoteRegistry")?.equals("Running", true),

            // ---- baseline (BaselineRules). Absence semantics per field. ----
            netbiosEnabled = int("hard.netbiosAdapters")?.let { it > 0 },
            // Absent = the default, which is the secure desktop.
            uacSecureDesktop = one("hard.secureDesktop")?.let { it != "0" } ?: true,
            memoryIntegrityRunning = vbs("hard.vbsRunning")?.contains("2"),
            memoryIntegrityAvailable = vbs("hard.vbsAvailable")?.contains("2"),
            credentialGuardRunning = vbs("hard.vbsRunning")?.contains("1"),
            // Home editions are EditionID Core*; only they lack Credential Guard.
            credentialGuardSupportedEdition = one("hard.edition")?.let { !it.startsWith("Core", true) },
            tpmWorking = one("hard.tpmStatus")?.equals("OK", true),
            smartAppControlState = int("hard.sac"),
            exploitMitigationsOff = if (one("hard.mitigationRead") == null) null
            else all("hard.mitigationOff").orEmpty(),
            smbClientRequiresSigning = bool("hard.smbClientSign"),
            smbServerRequiresSigning = bool("hard.smbServerSign"),
            smbInsecureGuestLogons = bool("hard.smbInsecureGuest"),
            printSpoolerRunning = one("hard.spooler")?.equals("Running", true),
            sharedPrinterCount = int("hard.sharedPrinters"),
            lockoutThreshold = int("acct.lockoutThreshold"),
            builtinAdministratorEnabled = bool("acct.builtinAdminEnabled"),
            // Absent = no policy = off. The inverse of the secure-desktop case.
            powerShellScriptBlockLogging = one("hard.scriptBlockLogging")?.let { it == "1" } ?: false,
            // Service names are installer-chosen text headed for the screen.
            unquotedServicePaths = if (one("svc.unquotedRead") == null) null
            else all("svc.unquoted").orEmpty().map { DisplaySafe.label(it) }.distinct(),
            // Count of TERMSRV/ targets from cmdkey; emitted even at zero, so a
            // missing key (cmdkey unreadable) is null and zero is a real pass.
            savedRemoteDesktopCredentials = int("cred.savedRdp"),
            // Only an explicitly weakened Office macro setting is emitted;
            // 'office.read' marks that an Office app was actually found, so no
            // Office install reads null rather than an empty (passing) list.
            officeMacroSecurityWeak = if (one("office.read") == null) null
            else all("office.macroWeak").orEmpty().map { DisplaySafe.label(it) }.distinct()
        )
    }

    /** Device Guard lists are only answers when the class was readable at all. */
    private fun vbs(key: String): List<String>? =
        if (one("hard.vbsRead") == null) null else one(key)?.split(',')?.map { it.trim() }.orEmpty()

    /**
     * What the antivirus is doing, which is a different question from what is
     * on the disk.
     *
     * Blanktick has no scanner and no network, so it cannot offer a second opinion
     * about files. It can read whether the scanner already present has been
     * quietly switched off in part, and whether it found something it never
     * finished dealing with — both entirely local, and neither surfaced by any
     * consumer tool this project has looked at.
     */
    private fun antivirusPosture(): AntivirusPosture? {
        val defender = one("av.defenderPresent") ?: return null
        if (defender.isBlank()) return null
        return AntivirusPosture(
            tamperProtectionEnabled = bool("av.tamperProtected"),
            behaviourMonitoringEnabled = bool("av.behaviorMonitor"),
            downloadScanningEnabled = bool("av.ioavProtection"),
            networkInspectionEnabled = bool("av.networkInspection"),
            antiSpywareEnabled = bool("av.antispyware"),
            knownThreatCount = int("av.threatsKnown"),
            // Only an answer if the threat list was actually readable; an empty
            // list from a failed query would read as "nothing active".
            activeThreatNames = if (one("av.threatsRead") == null) null
            else all("av.threatActive").orEmpty(),
            // 2 = audit mode, which logs but blocks nothing: not "on".
            unwantedAppBlocking = int("av.pua")?.let { it == 1 },
            controlledFolderAccess = int("av.cfa")?.let { it == 1 || it == 3 },
            // Policy is listed after local by the probe, so for a rule set in both
            // the policy value (which Windows enforces) is the one kept.
            asrBlockingRules = if (one("asr.read") == null) null
            else all("asr.rule").orEmpty()
                .mapNotNull { r -> r.split('=', limit = 2).takeIf { it.size == 2 } }
                .associate { (id, action) -> id.trim().lowercase() to action.trim() }
                .filterValues { it == "1" || it == "6" }.keys,
            // Almost always null on Windows: the exclusion list needs
            // administrator rights, and Blanktick does not ask for them. Reported as
            // a blind spot rather than as "no exclusions are configured".
            exclusionPaths = if (bool("av.exclusionsReadable") == true) all("av.exclusion").orEmpty()
            else null
        )
    }

    // -------------------------------------------------------- removable media

    /**
     * Drives attached right now.
     *
     * `null` only when the enumeration failed, so "nothing plugged in" (an empty
     * list) stays distinguishable from "could not look". `DSK-USB-002` treats
     * both as not-checkable, but for different reasons, and the probe screen
     * shows which.
     */
    private fun removableDrives(): List<RemovableDrive>? {
        if (one("drive.enumerated") == null) return null
        return all("drive").orEmpty().mapNotNull { row ->
            val f = row.split('	')
            val letter = f.getOrNull(0)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            RemovableDrive(
                letter = letter + ":",
                label = f.getOrNull(1)?.trim()?.takeIf { it.isNotBlank() }?.let { DisplaySafe.label(it) },
                fileSystem = f.getOrNull(2)?.trim()?.takeIf { it.isNotBlank() },
                sizeBytes = f.getOrNull(3)?.trim()?.toLongOrNull(),
                // Same shell property as the system drive: 1 and 5 are protected,
                // 2 and 6 are not, anything else is unknown and stays null rather
                // than being rounded towards a verdict.
                encrypted = when (f.getOrNull(4)?.trim()) {
                    "1", "5" -> true
                    "2", "6" -> false
                    else -> null
                }
            )
        }
    }

    // ------------------------------------------------------ installed software

    /**
     * What the uninstall registry AND the Store/UWP package list report — the
     * probe emits both as `program` rows, so together they match Settings > Apps.
     *
     * Returns `null` only when the registry enumeration itself failed, so "nothing
     * installed" and "could not look" stay distinguishable — an empty list from
     * a working query is a real answer. (The Store pass is additive and does not
     * gate the sentinel; if only it fails, the registry list still stands.)
     */
    private fun installedPrograms(): List<InstalledProgram>? {
        if (one("program.enumerated") == null) return null
        return all("program").orEmpty().mapNotNull { row ->
            val f = row.split('	')
            val name = f.getOrNull(0)?.trim().orEmpty()
            if (name.isEmpty()) return@mapNotNull null
            InstalledProgram(
                name = DisplaySafe.label(name),
                version = f.getOrNull(1)?.trim()?.takeIf { it.isNotBlank() },
                publisher = f.getOrNull(2)?.trim()?.takeIf { it.isNotBlank() }?.let { DisplaySafe.label(it) },
                installLocation = f.getOrNull(3)?.trim()?.takeIf { it.isNotBlank() },
                userWritableLocation = f.getOrNull(4)?.trim().equals("True", ignoreCase = true)
            )
        }
    }

    /**
     * Browser extensions, parsed from the probe's per-profile manifest sweep.
     *
     * `browser.ext.read` is the marker that at least one browser profile was
     * located: without it the list is `null` (not-checkable), never an empty
     * "no extensions found". Names arrive attacker-influenced and are run
     * through [DisplaySafe] before they can reach a screen.
     */
    private fun browserExtensions(): List<BrowserExtension>? {
        if (one("browser.ext.read") == null) return null
        return all("browser.ext").orEmpty().mapNotNull { row ->
            val f = row.split('	')
            val browser = f.getOrNull(0)?.trim().orEmpty()
            val id = f.getOrNull(1)?.trim().orEmpty()
            if (browser.isEmpty() || id.isEmpty()) return@mapNotNull null
            val rawName = f.getOrNull(2)?.trim().orEmpty()
            BrowserExtension(
                browser = browser,
                id = id,
                name = DisplaySafe.label(rawName.ifEmpty { id }),
                version = f.getOrNull(3)?.trim()?.takeIf { it.isNotBlank() },
                installSource = f.getOrNull(4)?.trim()?.takeIf { it.isNotBlank() }?.lowercase(),
                enabled = f.getOrNull(5)?.trim()?.let { it.equals("True", ignoreCase = true) },
                hostPermissions = f.getOrNull(6)?.trim().orEmpty()
                    .split(' ').map { it.trim() }.filter { it.isNotEmpty() },
                apiPermissions = f.getOrNull(7)?.trim().orEmpty()
                    .split(' ').map { it.trim() }.filter { it.isNotEmpty() }
            )
        }
    }

    // ------------------------------------------------ shared mobile-ish facts

    /**
     * BitLocker on the system volume, via the shell property.
     *
     * `Get-BitLockerVolume` needs elevation on most builds;
     * `System.Volume.BitLockerProtection` does not. Values: 1 on, 2 off, 3
     * encrypting, 6 on-but-suspended. Suspended counts as *not* protecting,
     * because that is exactly what it means — the key is sitting in the clear.
     */
    override fun diskEncrypted(): Boolean? = when (one("bitlocker.protection")) {
        "1", "5" -> true
        "2", "6" -> false
        else -> null
    }

    /**
     * Sign-in credential strength.
     *
     * Windows will not tell an unprivileged app whether the current user signs
     * in with a PIN, a password or a picture, so the only genuinely observable
     * fact is whether a credential is required at all. Everything else is
     * [ScreenLock.UNKNOWN], which `ACC-LOCK-001` treats as not checkable rather
     * than grading a strength nobody measured.
     */
    override fun screenLock(): ScreenLock? = when (bool("acct.currentPasswordRequired")) {
        false -> ScreenLock.NONE
        true -> ScreenLock.UNKNOWN
        null -> null      // domain or Microsoft account: not a local user
    }

    /**
     * How long the machine stays unlocked when left alone, worst case.
     *
     * Windows locks an idle session through any of three paths: a secure
     * screensaver, the `InactivityTimeoutSecs` policy, or going to sleep with
     * "require sign-in on wake" set. The earliest of those is the delay for one
     * power source; the answer is the WORSE of plugged-in and battery, because
     * the machine is only as locked as its laziest setting. No path at all on a
     * power source means it never locks itself there: [NEVER_LOCKS].
     *
     * `null` only when nothing was readable (no power plan, no screensaver
     * keys) — never "assume it locks".
     */
    override fun screenLockTimeoutSeconds(): Int? {
        val ssActive = one("lock.screenSaverActive") == "1"
        val ssSecure = one("lock.screenSaverIsSecure") == "1"
        val ssTimeout = int("lock.screenSaverTimeout")?.takeIf { it > 0 }
        val policy = int("lock.inactivityPolicy")?.takeIf { it > 0 }
        val common = listOfNotNull(if (ssActive && ssSecure) ssTimeout else null, policy)

        fun source(sleepKey: String, lockKey: String): Int? {
            val sleep = one(sleepKey)?.toLongOrNull()
            val lock = one(lockKey)?.toLongOrNull()
            if (sleep == null && lock == null && common.isEmpty()) return null
            val viaSleep = if (sleep != null && sleep > 0 && lock != 0L) sleep.coerceAtMost(Int.MAX_VALUE.toLong()).toInt() else null
            return (common + listOfNotNull(viaSleep)).minOrNull() ?: NEVER_LOCKS
        }

        val ac = source("power.STANDBYIDLE.ac", "power.CONSOLELOCK.ac")
        val dc = if (bool("power.hasBattery") == true) source("power.STANDBYIDLE.dc", "power.CONSOLELOCK.dc") else null
        if (ac == null && dc == null) {
            // No power plan readable: fall back to the old screensaver-only answer.
            return ssTimeout
        }
        return listOfNotNull(ac, dc).max()
    }

    private companion object {
        /** "Never locks itself on this power source" — see [screenLockTimeoutSeconds]. */
        const val NEVER_LOCKS = Int.MAX_VALUE

        /** Store/MSIX install root. Binaries here are signed at package level. */
        const val WINDOWS_APPS = "\\Program Files\\WindowsApps\\"
    }

    /**
     * Certificates added to this user's root store and not present machine-wide.
     *
     * See [WindowsProbe] for why the difference is taken rather than the raw
     * user store: Windows mirrors the machine roots into every user, so the
     * naive query returns ~50 legitimate certificates and would have produced
     * fifty critical findings on a healthy machine.
     *
     * Returns an empty list — a real "none found" — when the store was read and
     * held nothing extra, and `null` when it could not be read at all.
     */
    override fun userInstalledCaCerts(): List<CaCertificate>? {
        if (one("cert.storeRead") == null) return null
        return all("cert").orEmpty().mapNotNull { row ->
            val parts = row.split('	')
            if (parts.size < 3) return@mapNotNull null
            CaCertificate(
                subject = parts[0].substringAfter("CN=").substringBefore(',').trim()
                    .ifBlank { parts[0].trim() },
                issuer = parts[1].substringAfter("CN=").substringBefore(',').trim()
                    .ifBlank { parts[1].trim() },
                // Windows exposes the SHA-1 thumbprint here, not SHA-256.
                // Carried as-is rather than relabelled as something it is not.
                sha256 = parts[2].trim().uppercase(),
                notAfterEpochMillis = null,
                mdmInstalled = false
            )
        }
    }

    override fun dnsServers(): List<String>? = all("dns")?.distinct()

    /**
     * `false` only when VERIFIED not on Wi-Fi: no Wi-Fi adapter at all, or none
     * of them up. Counted by media type, so it does not depend on the language
     * netsh speaks. `null` when the adapter list could not be read.
     */
    private fun onWifi(): Boolean? {
        val adapters = int("wifi.adapters") ?: return null
        if (adapters == 0) return false
        val up = int("wifi.adaptersUp") ?: return null
        return up > 0
    }

    /**
     * The connected Wi-Fi network's security, from `netsh wlan show interfaces`
     * (no elevation). `null` when not connected, when netsh was blocked (Windows
     * 11 24H2+ without Location permission) or when its output was in a language
     * whose labels this does not parse — never a guessed security type.
     */
    override fun wifi(): WifiSnapshot? {
        if (onWifi() != true) return null
        if (!one("wifi.state").equals("connected", ignoreCase = true)) return null
        val auth = one("wifi.auth") ?: return null
        return WifiSnapshot(
            ssid = one("wifi.ssid"),
            security = parseWifiSecurity(auth, one("wifi.cipher")),
            gatewayMacChanged = routerVerdict?.changed
        )
    }

    // ------------------------------------------------------ network anomalies

    /** `false` only when the probe verified there is no default route at all. */
    private fun networkConnected(): Boolean? = when {
        bool("net.noGateway") == true -> false
        one("net.gateway") != null -> true
        else -> null
    }

    /** IP → MAC from the neighbour (ARP) cache on the default-route interface. */
    private val neighbors: Map<String, String>? by lazy {
        if (bool("net.neighborsRead") != true) return@lazy null
        all("net.neighbor").orEmpty().mapNotNull { row ->
            val f = row.split('\t')
            if (f.size < 2 || f[0].isBlank() || f[1].isBlank()) null else f[0].trim() to f[1].trim().uppercase()
        }.toMap()
    }

    private val routerMac: String? by lazy { one("net.gateway")?.let { neighbors?.get(it) } }

    /**
     * Other addresses claiming the router's MAC. `null` when the table was not
     * read or the router itself is not in it (nothing to compare against).
     */
    private fun routerMacSharedWith(): List<String>? {
        val table = neighbors ?: return null
        val gw = one("net.gateway") ?: return null
        val mac = table[gw] ?: return null
        return table.filter { (ip, m) -> m == mac && ip != gw }.keys.sorted()
    }

    /** Compared once per scan and remembered — see [NetworkBaseline]. Wi-Fi only. */
    /**
     * Model files are read from disk here (Kotlin, not the PowerShell probe): reading pickle
     * opcodes needs a parser, not a cmdlet. Skipped for a supplied probe (tests), which must
     * not read this computer's Downloads folder.
     */
    private val modelScan: ModelFileScan.Result? by lazy {
        if (probeOverride != null) null else runCatching { ModelFileScan.scan() }.getOrNull()
    }

    private fun mcpChanges(current: Map<String, String>): List<String> =
        if (probeOverride != null) emptyList() else McpBaseline.compareAndRemember(current)

    private val routerVerdict: NetworkBaseline.Verdict? by lazy {
        if (onWifi() != true) null else NetworkBaseline.compareAndRemember(one("wifi.ssid"), routerMac)
    }

    private fun hostsEntries(): List<HostsEntry>? {
        if (bool("hosts.read") != true) return null
        return all("hosts.entry").orEmpty().mapNotNull { row ->
            val f = row.split('\t')
            if (f.size < 2 || f[0].isBlank() || f[1].isBlank()) null else HostsEntry(ip = f[0].trim(), name = f[1].trim())
        }
    }

    private fun nearbyWifi(): List<NearbyWifi>? {
        if (bool("wifi.nearbyRead") != true) return null
        return all("wifi.nearby").orEmpty().mapNotNull { row ->
            val f = row.split('\t')
            if (f.size < 2) null
            else NearbyWifi(ssid = f[0].trim().ifEmpty { null }, security = parseWifiSecurity(f[1], null))
        }
    }

    internal fun parseWifiSecurity(auth: String, cipher: String?): WifiSecurity {
        val a = auth.trim().lowercase()
        val c = cipher?.trim()?.lowercase().orEmpty()
        return when {
            a.startsWith("wpa3") -> WifiSecurity.WPA3
            a.startsWith("wpa2") -> WifiSecurity.WPA2
            a.startsWith("wpa") -> WifiSecurity.WPA
            a == "owe" || a.contains("opportunistic") -> WifiSecurity.OWE
            a == "shared" || a.startsWith("shared") || c.startsWith("wep") -> WifiSecurity.WEP
            a == "open" && (c == "none" || c.isEmpty()) -> WifiSecurity.OPEN
            else -> WifiSecurity.UNKNOWN
        }
    }

    override fun proxyHostPort(): Pair<String, Int>? {
        if (one("proxy.enable") != "1") return null
        val server = one("proxy.server") ?: return null
        // May be "host:port" or "http=host:port;https=host:port".
        val first = server.split(';').firstOrNull()?.substringAfter('=') ?: return null
        val host = first.substringBeforeLast(':').trim().takeIf { it.isNotBlank() } ?: return null
        val port = first.substringAfterLast(':').trim().toIntOrNull() ?: return null
        return host to port
    }
}
