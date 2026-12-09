# Microsoft Store submission — Blanktick 0.3.0

Package: `desktop/build/msix/Blanktick-0.3.0.0-x64.msix`, built by `tools/build-msix.sh`
(identity `Blanktick.Blanktick`, publisher `CN=F25B47F8-C5F9-48BF-96CC-BE514754A452`).
It is unsigned on purpose: the Store signs MSIX packages when they are certified.

0.2.0 is a major update: Blanktick now **fixes** what it finds, from the app or from an
AI assistant the user has allowed. Every field below that described a report-only app has
been rewritten; the old wording ("never asks for elevation", "changes no system
settings", "read-only MCP server") must not be reused.

## 1. One-time account setup (done)

Partner Center account with Apps and games (Store ID 9MW3G5H3RF3M). The Store rejects any
upload whose identity does not match the reserved one exactly; `tools/build-msix.sh`
already carries it.

## 2. Submission fields

| Field | Value |
|---|---|
| Pricing | Free |
| Markets | All |
| Category | Security (if not offered: Utilities & tools) |
| Privacy policy URL | https://blanktick.org/privacy |
| Website | https://blanktick.org |
| Support contact | hello@blanktick.org |
| Age rating (IARC) | Utility app: no violence, no user-generated content, no sharing, no purchases → 3+ / Everyone |
| System requirements | Windows 10 version 1809 or later, x64 (the manifest minimum; only tested on Windows 11) |

**Restricted capability justification (runFullTrust):**
> Blanktick is a desktop (Win32/Java) app packaged as MSIX. It reads Windows security
> settings with built-in tools (PowerShell, Get-MpComputerStatus, registry reads) to report
> what is and is not protected, and runs Microsoft Defender's own command-line scanner
> (MpCmdRun.exe, report-only) for the optional whole-PC scan. From version 0.2.0 it can also
> fix a finding when the user presses Fix and confirms: it changes that one Windows setting
> with PowerShell, records the previous value so the change can be undone, and for settings
> that need administrator rights asks Windows for the standard UAC prompt for that single
> change. The app itself always runs as the signed-in user and installs no service. It makes
> no network requests.

**Notes for certification:**
> No account or sign-in is needed. Open the app and click "Run the first scan"; a full scan
> takes about two minutes. Findings that Blanktick can fix show a "Fix it" button: the first
> click shows what will change, the second applies it, and "Recent fixes" on the dashboard
> can undo it. Fixes that need administrator rights show the normal Windows UAC prompt;
> declining it changes nothing. "Scan whole PC" runs Microsoft Defender over every local
> drive and can take 30 minutes or more; it can be stopped at any time. The app has no
> network code, so it works offline and has no online features to test.

## 3. Listing (English)

**Product name:** Blanktick

**Short description:**
Blanktick, your antivirus built for AI. It finds where bad AI can get into your PC and now fixes it: one click, you see the change first, and you can undo it. Free, offline, no account.

**Description:**
Blanktick, your antivirus built for AI. Now it fixes what it finds.

Bad AI can get into your PC in ways normal antivirus never looks at: AI agents that outside content can hijack, AI model servers open to your whole network, AI keys saved in plain text, AI tools that download and run code. Blanktick finds these and dozens of Windows settings attackers change, and now it can put them right.

How fixing works:
• Press Fix on a finding. Blanktick shows exactly what will change, any side effect, and whether Windows will ask for administrator permission. Nothing happens until you confirm.
• Every change is recorded with the setting it replaced, and Recent fixes lets you undo it.
• Where only you can make the change (like Tamper Protection), Blanktick opens the exact Windows page.
• No one-click fix? Blanktick writes a ready-made question for your AI assistant to walk you through it.

What it does:
• Fixes 40+ problems with one click: firewall off, SMBv1, Windows Defender protections switched off, risky startup entries, hosts-file redirects, exposed AI model servers, Office macro settings and more
• Bad AI: hijackable AI agents (prompt injection), exposed AI model servers, plaintext AI keys, which tools your AI assistant may run, AI tools that download code, Windows Recall
• Your AI on your side: connect Claude or another AI agent. It can explain your results and, only if you switch it on in Settings, apply Blanktick's fixes for you. Admin changes still need your approval in Windows
• Live protection (preview): flags AI assistants being driven to run commands, ransomware-style file changes, credential theft and programs beaconing out, while the app is open
• Scan your whole PC: every file on every drive, using Windows' own Microsoft Defender engine
• Check a link before you open it, and check a password against a built-in list of breached passwords; nothing is sent anywhere

When Blanktick can't check something, it says so, with a reason. If a scan doesn't finish, you get no score instead of a made-up one.

Private by design: Blanktick has no network code. Nothing is uploaded, there's no account and there are no ads.

Blanktick works alongside Windows Security. Keep Windows Security switched on.

**What's new in this version:** Four new AI checks. Blanktick now finds downloaded AI model files that can run code when they're opened, warns when an AI tool (MCP server) you use has changed since your last scan, lists the AI apps installed on your PC, and tells you if a chatbot you protect with Blanktick AI Guard has never been tested or failed its test. Every AI finding is linked to the OWASP AI risk lists. Still fully offline.

**Features (up to 20, ≤ 200 chars each):**
- One-click fixes for 40+ security problems, each shown before it runs
- Undo any fix from Recent fixes; every change is logged with what it replaced
- Guided fixes open the exact Windows page when only you can make the change
- Finds where bad AI can get into your PC: hijackable agents, exposed AI models, leaked AI keys
- Spots AI model files that can run code when opened, and AI tools that changed since your last scan
- Your AI agent can explain results and, if you allow it, apply fixes for you
- Admin changes always go through the Windows permission prompt
- Shows what it checked and what it couldn't check, each with a reason
- 83 Windows security settings checked offline
- Live protection preview for ransomware, credential theft and hacker remote control
- Scans your whole PC: every file on every drive, with Microsoft Defender's engine
- Link checker for look-alike and phishing addresses
- Breached-password checker that never sends your password anywhere
- No account, no ads, nothing uploaded

**Search terms (max 7):** fix security settings, security scan, ransomware, full pc scan, ai security, windows security check, offline security

**Copyright:** © 2026 Blanktick

**Screenshots (1440×980, in this order):** `desktop/msix/screenshots/`
1. `01-this-computer.png` — "See what was checked, and what couldn't be"
2. `04-check-a-link.png` — "Check a link before you open it"
3. `06-check-a-password.png` — "Check a password without sending it anywhere"
4. `02-threats.png` — "Every finding, sorted by how much it matters"
5. `05-installed-software.png` — "Spot software past its security support"
6. `03-live-protection.png` — "Live protection while the app is open"

These still show 0.1.3 and no Fix buttons. A screenshot of a finding with its Fix control
and of Recent fixes should be added before or soon after the 0.2.0 submission; take them
from `--preview` mode (sample data, fixes refused there) so no real machine is shown.

**Store logos:** `desktop/msix/Assets/` (already inside the package).

## 4. Claims kept out of the listing

"100% protection", "removes viruses", "replaces Windows Security", "blocks all", "fixes
everything". Blanktick fixes settings from a fixed catalog (49 automatic, 16 guided); the
"Have Defender deal with what it found" fix asks Defender to act, so removal is Defender's.
Live protection is described as a preview that runs while the app is open, because that
is what the code does. "AI can fix your PC" always carries "only if you switch it on".
