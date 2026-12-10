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

Positioning (2026-12-10, his call): **Blanktick protects your AI.** Everything is AI
protection; the Windows checks are framed as protecting the PC your AI runs on.
(Replaces "Blanktick secures AI", 2026-12-09.) No "AI Guard" brand: say "Blanktick for bots".

**Product name:** Blanktick

**Short description:**
Blanktick protects your AI. It finds AI agents that can be hijacked, AI model servers open to your network, AI keys left in plain text and AI tools that changed behind your back, then fixes them with one click you can undo. Free, offline, no account.

**Description:**
Blanktick protects your AI.

Your PC runs AI now: Claude, ChatGPT, Copilot, local models, agents that read your files and run commands. Every one of them is a new way in. Antivirus looks for virus files. It doesn't look at what your AI can reach, what it's allowed to run, or who else can talk to it. Blanktick does.

What Blanktick protects:
• AI agents: finds assistants that a web page, email or document could hijack with hidden instructions (prompt injection), and shows which tools your AI can run without asking you
• AI models: finds local model servers like Ollama and LM Studio left open to your whole network, and downloaded model files that can run code when they're opened
• AI keys: finds API keys sitting in plain text in AI settings files, where any program can read them
• AI tools: warns when an AI tool (MCP server) you use has changed since your last scan, and lists every AI app on your PC
• Your chatbots and agents: Blanktick for bots, a free library you add to your own bot, stops prompt injection and blocks actions on other people's accounts inside the bot; the app tells you whether each bot has been tested and whether it's actually blocking attacks
• The PC your AI runs on: 83 Windows checks for the weak spots a hijacked AI agent or AI-written malware would use: firewall, Microsoft Defender, SMBv1, Office macros, startup entries, the hosts file and more

Fix it in one click, and stay in control:
• Press Fix and Blanktick shows exactly what will change. Nothing happens until you confirm.
• Every fix is logged with what it replaced, so you can undo it.
• Anything that needs administrator rights goes through the normal Windows permission prompt.
• Use your own AI to help: connect Claude or another AI agent to explain your results and, only if you switch it on, apply fixes for you.

Also included: live protection (preview) that flags an AI assistant being made to run commands, ransomware-style file changes and credential theft while the app is open; a whole-PC scan with Microsoft Defender's engine; a link checker; and a breached-password checker that never sends your password anywhere.

Protecting your AI shouldn't mean sending your data somewhere. Blanktick has no network code, and its build fails if any gets in. Nothing is uploaded. No account, no ads. It's open source, so you can check.

When Blanktick can't check something, it tells you why instead of showing a fake green tick. It works alongside Windows Security; keep Windows Security switched on.

**What's new in this version:** Four new AI checks. Blanktick now finds downloaded AI model files that can run code when they're opened, warns when an AI tool (MCP server) you use has changed since your last scan, lists the AI apps installed on your PC, and tells you if a chatbot you protect with Blanktick for bots has never been tested or failed its test. Every AI finding is linked to the OWASP AI risk lists. Still fully offline.

**Features (up to 20, ≤ 200 chars each):**
- Protects your AI: agents, models, keys, AI tools and your own chatbots
- Finds AI agents a web page, email or document could hijack (prompt injection)
- Finds Ollama, LM Studio and other model servers open to your network
- Finds AI API keys left in plain text where any program can read them
- Spots AI model files that can run code when opened, and AI tools that changed since your last scan
- Shows which tools your AI assistant can run without asking you
- Tells you if a chatbot protected by Blanktick for bots was never tested or isn't blocking attacks
- AI findings mapped to the OWASP Top 10 for LLM and agentic AI
- One-click fixes for 40+ problems, each shown to you before it runs
- Undo any fix; every change is logged with what it replaced
- Your own AI agent can explain results and, if you allow it, apply fixes
- 83 Windows checks for the weak spots a hijacked AI agent would use
- Live protection preview: flags AI assistants being made to run commands
- Whole-PC scan with Microsoft Defender's engine
- Link checker and breached-password checker; nothing is sent anywhere
- No network code, no account, no ads, open source

**Search terms (max 7):** ai security, protect ai, prompt injection, ai agent security, mcp security, ollama security, windows security check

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
