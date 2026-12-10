package com.blanktick.desktop.remediate

/**
 * Every fix Blanktick can apply or guide, keyed to the rule that finds the problem.
 *
 * ## What earns an AUTOMATIC fix
 *
 * A setting with one safe value, a way to read it back, and a way to put the old
 * value back. Most Windows hardening findings are that. Where the safe value
 * can break something real (requiring SMB signing, Controlled Folder Access,
 * LSA protection), the fix says so in [Fix.sideEffects] *before* it runs, and
 * undo restores exactly what was there.
 *
 * ## What stays GUIDED
 *
 * Anything where the right answer depends on what the person intends (uninstall
 * which program, forget which network), anything Windows only lets a person do
 * (Tamper Protection, Smart App Control, firmware Secure Boot), and anything
 * whose undo would need a secret Blanktick will not keep. For those Blanktick
 * opens the exact page and changes nothing.
 *
 * Rules with no entry here keep their written remediation only.
 */
object FixCatalog {

    private val RUN_KEYS = setOf(
        "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
    ).map { it.lowercase() }.toSet()

    private fun location(t: Target) = t.evidence["location"].orEmpty()

    private fun isRunKey(loc: String) = loc.lowercase() in RUN_KEYS
    private fun isStartupFolder(loc: String) =
        loc.lowercase().replace('/', '\\').trimEnd('\\').endsWith("\\start menu\\programs\\startup")

    private fun autorunFixable(t: Target): Boolean {
        val loc = location(t)
        return t.subject.isNotBlank() && (isRunKey(loc) || isStartupFolder(loc))
    }

    private fun autorunNeedsAdmin(t: Target): Boolean {
        val loc = location(t).lowercase()
        return loc.startsWith("hklm:") || loc.contains("\\programdata\\")
    }

    private val SAFE_SERVICE_NAME = Regex("[A-Za-z0-9_.\\- ]{1,80}")

    private val autorunDisable = { id: String, rule: String ->
        Fix(
            id = id, ruleId = rule, script = "autorun-disable",
            title = "Stop it starting automatically",
            whatChanges = "Removes this entry from the place that launches it at sign-in and keeps a " +
                "copy, so it no longer starts by itself. The program is not deleted or uninstalled.",
            sideEffects = "If it was something you rely on, it will no longer start until you undo this.",
            needsAdmin = ::autorunNeedsAdmin,
            applies = ::autorunFixable,
            verify = mapOf("present" to "False")
        )
    }

    val all: List<Fix> = listOf(
        // ---- network sharing & broadcast -----------------------------------
        Fix(
            id = "smb1-off", verify = mapOf("SMB1" to "0"), ruleId = "DSK-NET-003", subjects = setOf("smb1"),
            title = "Turn off SMBv1",
            whatChanges = "Switches off the SMBv1 file-sharing server (registry SMB1=0 and the SMB server configuration).",
            sideEffects = "Very old devices (pre-2010 NAS boxes, Windows XP) will no longer reach shares on this PC."
        ),
        Fix(
            id = "llmnr-netbios-off", verify = mapOf("EnableMulticast" to "0"), ruleId = "DSK-NET-003", subjects = setOf("llmnr", "netbios"),
            title = "Stop broadcasting name lookups (LLMNR and NetBIOS)",
            whatChanges = "Sets the Multicast Name Resolution policy off and disables NetBIOS over TCP/IP on " +
                "each network adapter that has it on.",
            sideEffects = "Rarely noticed at home. Some old office networks find printers by NetBIOS name."
        ),
        Fix(
            id = "smb-insecure-guest-off", verify = mapOf("EnableInsecureGuestLogons" to "False"), ruleId = "DSK-SMB-001", subjects = setOf("insecureGuest"),
            title = "Refuse shares that ask for no password",
            whatChanges = "Sets the SMB client's EnableInsecureGuestLogons to off.",
            sideEffects = "A NAS set up for anonymous guest access will stop opening until it is given a user and password."
        ),
        Fix(
            id = "smb-signing-on", verify = mapOf("clientRequire" to "True", "serverRequire" to "True"), ruleId = "DSK-SMB-001", subjects = setOf("signing"),
            title = "Require signed file-sharing traffic",
            whatChanges = "Sets RequireSecuritySignature on for both the SMB client and the SMB server.",
            sideEffects = "Some older NAS devices do not support signing and will stop connecting."
        ),
        Fix(
            id = "printers-unshare", verify = mapOf("sharedCount" to "0"), ruleId = "DSK-SPOOL-001",
            title = "Stop sharing printers to the network",
            whatChanges = "Turns off sharing on every printer that is currently shared. The printers keep working on this PC.",
            sideEffects = "Other computers that printed through this one will need their own connection to the printer."
        ),
        Fix(
            id = "remote-service-off", verify = mapOf("startType" to "Disabled"), ruleId = "DSK-RMT-002",
            subjects = setOf("Windows Remote Management", "Remote Registry"),
            title = "Stop and disable this remote-administration service",
            whatChanges = "Stops the service and sets it to Disabled so it does not come back after a restart.",
            sideEffects = "IT tools that manage this PC remotely through it will stop working."
        ),
        Fix(
            id = "rdp-off", verify = mapOf("fDenyTSConnections" to "1"), ruleId = "DSK-RMT-001", subjects = setOf("Remote Desktop"),
            title = "Turn off Remote Desktop",
            whatChanges = "Sets Remote Desktop to deny incoming connections (fDenyTSConnections=1).",
            sideEffects = "Nobody, including you, can connect to this PC with Remote Desktop until it is turned back on."
        ),
        Fix(
            id = "sshd-off", verify = mapOf("startType" to "Disabled"), ruleId = "DSK-RMT-001", subjects = setOf("OpenSSH Server"),
            title = "Stop and disable the OpenSSH server",
            whatChanges = "Stops the sshd service and sets it to Disabled.",
            sideEffects = "SSH connections into this PC will be refused."
        ),
        Fix(
            id = "firewall-on", ruleId = "DSK-FW-001",
            title = "Turn the firewall back on",
            whatChanges = "Switches Windows Firewall on for each network profile that was off.",
            applies = { t -> t.evidence["profilesOff"].orEmpty().split(',').any { it.isNotBlank() } }
        ),
        Fix(
            id = "dns-reset", ruleId = "NET-DNS-001",
            title = "Go back to your network's own DNS",
            whatChanges = "Removes the manually set DNS servers from each connected adapter so it uses the " +
                "ones your router hands out.",
            sideEffects = "If you set a DNS server on purpose (a filtering or privacy service), this removes it."
        ),
        Fix(
            id = "hosts-disable-entries", ruleId = "DSK-NET-011",
            title = "Switch off these hosts-file redirections",
            whatChanges = "Comments out the listed lines in the hosts file (they stay in the file, marked " +
                "'# blanktick-disabled'), after copying the whole file to a backup.",
            sideEffects = "Any of them that you added on purpose (a blocklist, a dev setup) stops working.",
            applies = { t -> t.evidence["entries"].orEmpty().isNotBlank() }
        ),
        Fix(
            id = "pac-remove", verify = mapOf("AutoConfigURL" to "<absent>"), ruleId = "DSK-NET-013",
            title = "Remove the proxy script",
            whatChanges = "Clears the automatic proxy configuration script address, for your account and for the machine.",
            sideEffects = "A workplace that routes traffic through that script will see this PC lose access to some sites."
        ),

        // ---- sign-in and credentials ----------------------------------------
        Fix(
            id = "uac-secure-desktop", verify = mapOf("PromptOnSecureDesktop" to "1"), ruleId = "DSK-UAC-001", subjects = setOf("secureDesktop"),
            title = "Show the administrator prompt on the secure desktop",
            whatChanges = "Sets PromptOnSecureDesktop=1, so other programs cannot click the prompt for you."
        ),
        Fix(
            id = "wdigest-off", verify = mapOf("UseLogonCredential" to "0"), ruleId = "DSK-CRED-001", subjects = setOf("wdigest"),
            title = "Stop keeping your password in readable form",
            whatChanges = "Sets WDigest UseLogonCredential=0. Takes effect the next time you sign in."
        ),
        Fix(
            id = "lsa-protection-on", verify = mapOf("RunAsPPL" to "1"), ruleId = "DSK-CRED-001", subjects = setOf("lsa"),
            title = "Turn on LSA protection",
            whatChanges = "Sets RunAsPPL=1 so stored sign-in details are protected from other programs.",
            sideEffects = "A few old smart-card or password-sync tools load into this process and will be blocked.",
            needsRestart = true
        ),
        Fix(
            id = "autologon-password-remove", verify = mapOf("DefaultPasswordPresent" to "False"), ruleId = "DSK-CRED-002",
            title = "Delete the stored sign-in password",
            whatChanges = "Removes the plain-text DefaultPassword and turns automatic sign-in off.",
            sideEffects = "This PC will ask for a password at start-up instead of signing in by itself.",
            reversible = false,
            notReversibleWhy = "undoing it would mean Blanktick keeping your password in its log, which it will not do. " +
                "To sign in automatically again, set it up again in Windows."
        ),
        Fix(
            id = "builtin-admin-off", verify = mapOf("enabled" to "False"), ruleId = "DSK-ADM-002",
            title = "Switch off the built-in Administrator account",
            whatChanges = "Disables the account with the well-known SID ending -500. Refuses if you are signed in as it."
        ),
        Fix(
            id = "guest-off", verify = mapOf("enabled" to "False"), ruleId = "DSK-ACC-002",
            title = "Switch off the Guest account",
            whatChanges = "Disables the built-in Guest account (SID ending -501)."
        ),
        Fix(
            id = "rdp-saved-creds-remove", verify = mapOf("count" to "0"), ruleId = "DSK-CRED-003",
            title = "Delete saved Remote Desktop passwords",
            whatChanges = "Deletes every saved TERMSRV/ credential from Windows Credential Manager for your account.",
            sideEffects = "You will type the password next time you connect to those computers.",
            needsAdmin = { false },
            reversible = false,
            notReversibleWhy = "the passwords are not kept anywhere once deleted, by design."
        ),

        // ---- antivirus ------------------------------------------------------
        Fix(
            id = "defender-realtime-on", verify = mapOf("RealTimeProtectionEnabled" to "True"), ruleId = "DSK-AV-001",
            title = "Turn real-time protection back on",
            whatChanges = "Sets Microsoft Defender's DisableRealtimeMonitoring to off. If Tamper Protection or " +
                "another antivirus prevents it, the result says so.",
            applies = { t -> t.evidence["product"]?.contains("Defender", ignoreCase = true) != false }
        ),
        Fix(
            id = "defender-feature-on", verify = mapOf("value" to "False"), ruleId = "DSK-AV-003",
            subjects = setOf("behaviour monitoring", "download and attachment scanning", "network inspection"),
            title = "Turn this antivirus protection back on",
            whatChanges = "Re-enables the switched-off Microsoft Defender feature with Set-MpPreference."
        ),
        Fix(
            id = "defender-pua-on", verify = mapOf("PUAProtection" to "1"), ruleId = "DSK-AV-006",
            title = "Block adware and bundled junk",
            whatChanges = "Sets Microsoft Defender's PUAProtection to 1 (block)."
        ),
        Fix(
            id = "defender-cfa-on", verify = mapOf("EnableControlledFolderAccess" to "1"), ruleId = "DSK-CFA-001",
            title = "Turn on ransomware protection for your folders",
            whatChanges = "Turns on Controlled Folder Access in Microsoft Defender.",
            sideEffects = "Some apps (games saving to Documents, older editors) get blocked until you allow them " +
                "in Windows Security. Undo turns it back off."
        ),
        Fix(
            id = "defender-update", ruleId = "DSK-AV-002",
            title = "Update malware definitions now",
            whatChanges = "Asks Microsoft Defender to download its latest definitions (Update-MpSignature). " +
                "Defender makes the connection, not Blanktick.",
            reversible = false, notReversibleWhy = "there is nothing to undo; newer definitions replace older ones.",
            timeoutSeconds = 600
        ),
        Fix(
            id = "defender-remove-threats", ruleId = "DSK-AV-005",
            title = "Have Defender deal with what it found",
            whatChanges = "Runs Remove-MpThreat, which quarantines or removes every active detection.",
            sideEffects = "If a detection is something you trust, restore it from Windows Security > Protection history.",
            reversible = false,
            notReversibleWhy = "Defender keeps the quarantine; restoring is done in Windows Security > Protection history.",
            timeoutSeconds = 600
        ),
        Fix(
            id = "asr-standard-on", ruleId = "DSK-ASR-001",
            title = "Switch on Microsoft's standard attack blockers",
            whatChanges = "Turns on three Microsoft Defender attack surface reduction rules in Block mode: password " +
                "theft from LSASS, vulnerable signed drivers, and WMI-subscription persistence.",
            sideEffects = "Microsoft recommends these for every PC; rarely, an old tool is blocked and Windows Security says so.",
            verify = mapOf("blocking" to "3")
        ),
        Fix(
            id = "exploit-mitigations-on", verify = mapOf("off" to ""), ruleId = "DSK-EXP-001",
            title = "Turn exploit protection back on",
            whatChanges = "Sets each system-wide exploit mitigation that is explicitly off back to its default (on).",
            needsRestart = true
        ),
        Fix(
            id = "smartscreen-on", ruleId = "DSK-REP-001",
            title = "Turn SmartScreen back on",
            whatChanges = "Sets SmartScreen for apps and files to warn, and clears a policy that switched it off."
        ),
        Fix(
            id = "driver-blocklist-on", verify = mapOf("VulnerableDriverBlocklistEnable" to "1"), ruleId = "DSK-DRV-001",
            title = "Turn on Microsoft's vulnerable driver blocklist",
            whatChanges = "Sets VulnerableDriverBlocklistEnable=1 so known-exploitable drivers are refused at load.",
            sideEffects = "The flagged driver will not load after a restart; the hardware or tool using it may need an update.",
            needsRestart = true
        ),

        // ---- system behaviour -----------------------------------------------
        Fix(
            id = "ps-logging-on", verify = mapOf("EnableScriptBlockLogging" to "1"), ruleId = "DSK-PS-002",
            title = "Record PowerShell commands",
            whatChanges = "Turns on PowerShell script block logging (the Windows event log keeps what ran)."
        ),
        Fix(
            id = "ps2-remove", ruleId = "DSK-PS-001",
            title = "Remove the old PowerShell 2.0 engine",
            whatChanges = "Turns off the Windows features MicrosoftWindowsPowerShellV2 and ...V2Root.",
            timeoutSeconds = 900
        ),
        Fix(
            id = "usb-autorun-block", ruleId = "DSK-USB-001",
            title = "Stop programs starting from plugged-in drives",
            whatChanges = "Adds removable drives to the NoDriveTypeAutoRun policy for this machine."
        ),
        Fix(
            id = "updates-policy-on", ruleId = "DSK-UPD-001",
            title = "Let Windows Update install on its own again",
            whatChanges = "Clears the NoAutoUpdate policy and sets the Windows Update service back to Manual start if it was Disabled."
        ),
        Fix(
            id = "updates-check-now", ruleId = "DSK-UPD-002",
            title = "Check for updates now",
            whatChanges = "Starts a Windows Update scan and opens Windows Update. Windows Update makes the connection.",
            needsAdmin = { false }, reversible = false, notReversibleWhy = "it only starts a check."
        ),
        Fix(
            id = "updates-check-now-stale", ruleId = "DSK-UPD-003", script = "updates-check-now",
            title = "Check for updates now",
            whatChanges = "Starts a Windows Update scan and opens Windows Update. Windows Update makes the connection.",
            needsAdmin = { false }, reversible = false, notReversibleWhy = "it only starts a check."
        ),
        Fix(
            id = "lock-on-wake", verify = mapOf("ac" to "1", "dc" to "1"), ruleId = "DSK-LOCK-001",
            title = "Ask for a password when the PC wakes",
            whatChanges = "Sets the 'require sign-in on wakeup' power setting on, plugged in and on battery.",
            needsAdmin = { false }
        ),
        Fix(
            id = "office-macros-safe", ruleId = "DSK-OFF-001",
            title = "Put Office macro protection back to default",
            whatChanges = "Removes your account's settings that unblocked internet macros or enabled all macros, " +
                "so Office goes back to blocking/warning. Policies set by an organisation are left alone and reported.",
            needsAdmin = { false }
        ),
        Fix(
            id = "service-path-quote", ruleId = "DSK-SVC-001",
            title = "Quote this service's path",
            whatChanges = "Puts quotes around the program path in the service's ImagePath so Windows cannot be " +
                "tricked into running a different program from a parent folder.",
            applies = { t -> SAFE_SERVICE_NAME.matches(t.subject) }
        ),
        autorunDisable("autorun-disable", "DSK-AUTO-001"),
        autorunDisable("autorun-disable-unsigned", "DSK-MAL-002"),
        *listOf("DSK-AUTO-001" to "", "DSK-MAL-002" to "-unsigned").flatMap { (rule, sfx) -> listOf(
            Fix(
                id = "autorun-task-disable$sfx", ruleId = rule, script = "autorun-task-disable",
                title = "Switch off this scheduled task",
                whatChanges = "Disables the scheduled task so it no longer runs. It is not deleted; Undo switches it back on.",
                sideEffects = "Whatever the task did (updates, sync, a helper) stops until you undo this.",
                applies = { t -> location(t).startsWith("Scheduled task ") && !location(t).startsWith("Scheduled task \\Microsoft\\") },
                verify = mapOf("state" to "Disabled")
            ),
            Fix(
                id = "autorun-service-disable$sfx", ruleId = rule, script = "autorun-service-disable",
                title = "Stop and switch off this service",
                whatChanges = "Stops the service and sets it to Disabled. It is not uninstalled; Undo restores how it started.",
                sideEffects = "The program the service belongs to may stop working properly until you undo this.",
                applies = { t -> location(t) == "Service" && SAFE_SERVICE_NAME.matches(t.subject) },
                verify = mapOf("startType" to "Disabled")
            ),
            Fix(
                id = "autorun-wmi-remove$sfx", ruleId = rule, script = "autorun-wmi-remove",
                title = "Remove this WMI event subscription",
                whatChanges = "Saves the subscription's full definition to ProgramData\\Blanktick\\backups, then removes its " +
                    "filter, consumer and binding so it can no longer start anything.",
                sideEffects = "Some management and monitoring tools use these on purpose; theirs would stop working.",
                reversible = false,
                notReversibleWhy = "Windows cannot re-create a subscription from Blanktick's log; the saved definition lets " +
                    "you or IT put it back by hand.",
                applies = { t -> location(t) == "WMI subscription" && t.subject.isNotBlank() && t.subject != "SCM Event Log Filter" },
                verify = mapOf("present" to "False")
            )
        ) }.toTypedArray(),
        Fix(
            id = "masquerade-stop-scan", ruleId = "DSK-MAL-001",
            title = "Stop this program and scan it",
            whatChanges = "Ends every running process started from this file and has Microsoft Defender scan the file.",
            sideEffects = "Unsaved work in that program is lost. The file is not deleted unless Defender decides to.",
            reversible = false, notReversibleWhy = "a stopped process cannot be resumed; it can only be started again.",
            applies = { t -> t.evidence["path"].orEmpty().matches(Regex("(?i)[a-z]:\\\\.+\\.exe")) },
            timeoutSeconds = 600
        ),
        Fix(
            id = "root-cert-remove", verify = mapOf("present" to "False"), ruleId = "DSK-CA-001",
            title = "Remove this certificate authority",
            whatChanges = "Exports the certificate to a backup file, then removes it from the machine's trusted root store.",
            sideEffects = "If your workplace or a security product installed it, their inspection of your traffic " +
                "breaks and some sites may show certificate errors.",
            applies = { t -> t.evidence["thumbprint"].orEmpty().matches(Regex("[0-9A-Fa-f]{40}")) }
        ),
        Fix(
            id = "ollama-localhost", verify = mapOf("OLLAMA_HOST" to "127.0.0.1"), ruleId = "DSK-AI-001",
            title = "Make Ollama listen on this computer only",
            whatChanges = "Sets your account's OLLAMA_HOST environment variable to 127.0.0.1. Restart Ollama for it to apply.",
            needsAdmin = { false },
            applies = { t -> t.evidence["process"].orEmpty().contains("ollama", ignoreCase = true) }
        ),
        Fix(
            id = "ai-guard-block", ruleId = "DSK-AI-007",
            title = "Make AI Guard block attacks on these chatbots",
            whatChanges = "Sets the bots' mode to \"block\" in Blanktick AI Guard's policy " +
                "(%APPDATA%\\Blanktick\\ai-guard\\policy.json). Running bots pick it up within seconds.",
            needsAdmin = { false },
            applies = { t -> t.evidence["bots"].orEmpty().isNotBlank() }
        ),

        // ---- guided: Blanktick opens the page, the person acts ---------------
        guided("open-core-isolation", "DSK-VBS-001", "Open Core isolation settings"),
        guided("open-tamper-protection", "DSK-AV-004", "Open virus & threat protection settings"),
        guided("open-smart-app-control", "DSK-SAC-001", "Open Smart App Control settings"),
        guided("open-accounts", "DSK-ADM-001", "Open account settings"),
        guided("open-accounts-passwordless", "DSK-ACC-001", "Open account settings", script = "open-accounts"),
        guided("open-installed-apps", "DSK-SW-001", "Open installed apps"),
        guided("open-installed-apps-outdated", "DSK-SW-002", "Open installed apps", script = "open-installed-apps"),
        guided("open-bitlocker", "DSK-USB-002", "Open BitLocker drive encryption"),
        guided("open-wifi", "NET-WIFI-001", "Open Wi-Fi settings"),
        guided("open-wifi-router", "NET-WIFI-002", "Open Wi-Fi settings", script = "open-wifi"),
        guided("open-wifi-evil-twin", "DSK-NET-012", "Open Wi-Fi settings", script = "open-wifi"),
        guided("open-network", "NET-DNS-002", "Open network settings"),
        guided("open-recall", "DSK-AI-004", "Open Recall & snapshots settings"),
        guided("open-user-certs", "NET-CA-001", "Open your certificate store").let { g ->
            Fix(
                id = g.id, ruleId = g.ruleId, title = g.title, whatChanges = g.whatChanges,
                mode = FixMode.GUIDED, script = g.script, needsAdmin = { false },
                applies = { t -> t.subject != "mdm" }
            )
        },
        guided("open-extensions", "DSK-EXT-001", "Open this browser's extensions page"),
        guided("open-extensions-reach", "DSK-EXT-002", "Open this browser's extensions page", script = "open-extensions")
    )

    private fun guided(id: String, rule: String, title: String, script: String = id) = Fix(
        id = id, ruleId = rule, title = title,
        whatChanges = "Opens the page where this is changed. Blanktick changes nothing itself.",
        mode = FixMode.GUIDED, script = script, needsAdmin = { false }
    )

    private val index: Map<String, Fix> by lazy { all.associateBy { it.id } }

    fun byId(id: String): Fix? = index[id]
}
