---
name: security-checkup
description: Check this Windows PC's security posture with Blanktick's MCP tools, explain it honestly, and help fix it. Use when the user asks how secure their computer is, what changed since the last scan, whether a specific setting or finding applies, or wants a Wireshark capture reviewed.
---

# Security check-up with Blanktick

Blanktick reads this machine, reports, and can fix what it finds. Every tool is a
question except `blanktick_fix_apply` and `blanktick_fix_undo`, which change the PC.

## Pick the cheapest tool that answers the question

| The user wants | Call |
|---|---|
| A full picture | `blanktick_scan` (about 100 s — tell the user it is running) |
| "What changed?" | `blanktick_changes`, then `blanktick_history` for the trend |
| "Have I ever had X?" | `blanktick_search` with `severity` / `rule` / `category` / `since` |
| The raw readings behind a finding | `blanktick_facts` |
| "What exactly does it run?" | `blanktick_probe_script` |
| What can't be checked here | `blanktick_coverage` |
| A network capture reviewed | `blanktick_netlog` with the path to their exported Wireshark CSV |
| What can be fixed | `blanktick_fixes` |
| Exactly what a fix would do | `blanktick_fix_preview` with `fix` and `finding` |
| Fix it | `blanktick_fix_apply` (see the rules below) |
| What has been changed, and undo | `blanktick_fix_log`, then `blanktick_fix_undo` with `entry` |

`blanktick_coverage` reuses the session's scan, so after one `blanktick_scan` it
answers instantly; called first, it runs the scan itself — budget the same ~100 s.
`blanktick_facts` reads the machine fresh on every call, so call it once and reuse
the answer.

History, search and changes read a stored record that is **empty until the user
sets `keepHistory=true`** in `%APPDATA%\Blanktick\settings.conf`. If they come back
empty, say that, and offer a live scan instead.

## Two rules for every summary

1. **"Could not check" is not "fine".** A null fact or an unobservable rule means the
   machine would not answer. List those separately; never fold them into the passes.
2. **The score only means something next to coverage.** It is 100 minus deductions,
   so a machine where little could be checked scores high. Always give the number of
   checks that ran and the number that could not, alongside the score. When two
   scans ran different numbers of checks, say so before comparing their scores.

## How to report

- Lead with the findings that matter most (Critical, then High), each with Blanktick's
  own fix text and the rule id.
- Then what could not be checked, and why.
- Stored results are dated: say how old they are. A day-old record is not a live reading.
- Do not run your own shell commands to "fix" anything. Use Blanktick's fixes, or offer the steps.

## Rules for fixing

1. **Only when the user asks.** A check-up reports; it does not fix.
2. **Preview first.** Call `blanktick_fix_preview`, then tell the user what will change, the side
   effects it lists, whether it needs admin, and whether it can be undone. Apply only after they agree.
3. **The user's switch decides.** `blanktick_fix_apply` refuses unless they turned on "Let AI
   assistants apply fixes" in Blanktick > Settings. If it refuses, do not look for another way:
   tell them they can press Fix on that finding in the Blanktick window, or turn the setting on.
4. **Admin fixes need the user at the screen.** Windows shows a UAC prompt. If it is not on
   screen, it may be a flashing shield in the taskbar; it gives up after about two minutes.
5. **A fix is not proof.** Afterwards run `blanktick_scan` with `refresh=true` and report whether
   the finding is actually gone.
6. **No fix for it?** Use the finding's written remediation and walk the user through it step by
   step, saying what each step changes and how to undo it.
