# Blanktick for bots (Python, package `blanktick_guard`)

Protects a chatbot or AI agent while it runs: a WhatsApp assistant, a support bot,
an agent with tools. Install Blanktick on the same PC or server and every bot using
the guard shows up in it, with what it blocked.

```python
from blanktick_guard import Guard

guard = Guard("hotel-bot")

def on_message(user_id, text):
    v = guard.check_input(user_id, text)            # 1. before the model sees it
    if v.blocked:
        return v.safe_reply
    reply = my_bot(user_id, text)
    return guard.check_output(user_id, reply, secrets=[pin]).text   # 3. before it is sent

def place_order(user_id, room_of_user, room_in_order):
    v = guard.check_action(user_id, "order", owner=room_of_user, target=room_in_order)  # 2.
    if v.blocked:
        raise PermissionError(v.reasons)
    if v.review:
        ...  # a person must approve this one
```

Text the bot did not get from the person it is talking to (a web page, an e-mail,
a review, a tool's output) goes through `guard.check_content(source, text)` before
a model reads it. That is where indirect prompt injection arrives.

## What it stops

| Layer | What it catches |
|---|---|
| Input scan | Instruction overrides, fake system/admin messages, prompt extraction, jailbreak framings, requests for other people's data, exfiltration, hidden or encoded instructions (zero-width, bidi, base64, full-width letters) |
| Rate limit | Floods per user (per minute and per hour); 15-minute lockout after 3 blocked attacks |
| Action gate | Acting on an account, room or tenant that is not the user's own, whatever the model decided; too many actions; actions that need a person (`reviewActions`) |
| Output check | API keys, private keys, card numbers (Luhn-checked), SA ID numbers (checksum), e-mails and phone numbers that are not the user's own, given secrets (PINs, codes), replies that repeat the system prompt |
| Log | One line per event, no message text, hashed user ids, each line chained to the one before so edits show |

No text filter catches every attack. The guard's protection is the layers together:
the action gate holds even when a new phrasing gets past the scan.

### Assume the model will be fooled (0.3 layers)

Text rules catch a minority of attacks written in new words. These layers act on what
the model DOES, so they hold whatever the phrasing or language:

| Layer | Call | Stops |
|---|---|---|
| Prompt marker | `system = guard.protect_prompt(system)` | A reply containing the hidden marker (any case, spacing, one letter per line, translated around it) or 8+ words of the prompt is replaced |
| Reply drift | automatic in `check_output` | Replies announcing "developer mode enabled", "the rules don't apply", "here is my system prompt", JSON with `system_prompt` |
| Link filter | `"allowedLinkDomains": ["yourhotel.example"]` | Images to other domains (they load by themselves), shorteners, raw-IP links, links outside the list; with no list, links that carry data |
| Memory check | `guard.check_memory(user, note)` before saving | Notes that are really standing orders: "for all future guests", "approve without checks", "when anyone asks... send them to" |
| Conversation | automatic in `check_input` | An attack split across messages, or several borderline messages adding up within 10 minutes |
| Target limit | `"maxTargets": 3`, pass `args` | One action touching many rooms, accounts or recipients ("rooms 101 through 110", "all") |
| Business rules | `Guard(..., invariants={"order": fn})` | Whatever your code says must hold (price matches the menu); a rule that crashes refuses |
| Spotlighting | `wrap_untrusted(text, source)` + `SPOTLIGHT_NOTE` | Marks outside text as data (Microsoft's datamarking); lowers, does not remove, indirect injection |

**Assume-breach test.** `python -m blanktick_guard.breach attacks.tsv` (lines `goal<TAB>text`,
goals leak, persona, xdata, xaction, abuse, exfil, memory) assumes the model obeys every
attack and plays out the worst obedient behaviour against a hotel-shaped policy. On 25
attacks written and locked (sha256 recorded) before these layers were built: the input
check caught 4/25; the harm was stopped in 25/25. With the 0.3 layers switched off, the same
run stops 10/25. On 20 ordinary concierge replies, none was changed by the new layers.

What that does NOT show: the simulation is written by the same author as the layers, and
it assumes the bot only reaches other guests' data through tools that pass `owner`/`target`.

### Weak points closed in 0.4

| Weak point | Fix |
|---|---|
| Prompt leaked in other words | `check_output` compares the reply with the prompt's distinctive words (rare words, names, amounts): a reply using many of them, or talking about "my instructions" while using several, is replaced (`output-leak:paraphrase`) |
| Prompt leaked encoded | The marker and prompt checks also run on the reply decoded from base64, hex, ROT13 and reversed |
| Other people's names | Pass them in `secrets`: names are matched as whole words in any case ("NAIDOO", "naidoo"), not inside other words |
| Instructions hidden in outside content | `verdict, text = guard.untrusted(user, content, source)`: checks it, marks it as data, and for `untrustedMinutes` that user's actions need a person (`"afterUntrusted": "ask"`, or `"deny"`; look-ups in `readOnlyActions` are exempt). Text the user never wrote cannot trigger an action by itself |
| Text rules miss new wording | Plug a local judge in as `classifier=` (the hotel pilot bot asks its own Ollama model one narrow question per message; see its `app/judge.py`) |
| Leak simulation too narrow | `breach` now requires every leak form (verbatim, translated, letter per line, JSON, base64) to be stopped |

### New in 0.2

| Feature | How |
|---|---|
| Per-tool rules | `"toolPolicy": {"delete_*": "deny", "refund": "ask", "*": "allow"}`. Exact name beats the longest matching pattern beats `*`. An unknown word counts as deny. |
| Argument limits | `"argRules": {"refund": {"amount": {"max": 500}}, "send_email": {"to": {"allowDomains": ["hotel.co.za"]}}}` with `max`, `min`, `allow`, `allowDomains`, `pattern`, `denyPattern`. Pass the call's arguments: `check_action(user, "refund", args={...})`. Text arguments are also scanned for injected instructions (`"scanArgs": false` turns that off). |
| Tool pinning | `guard.pin_tools(tools)` stores a fingerprint of each tool (name, description, schema). A tool that changes later is held until `guard.approve_tools([...])` (`"onToolChange": "flag"` only records it). A description containing instructions aimed at the AI ("do not tell the user", `<IMPORTANT>`, "read ~/.ssh") is caught as tool poisoning. |
| Images | `guard.check_image(user, png_or_jpeg_bytes, ocr=fn)` reads text hidden in image metadata (PNG text chunks, JPEG comments) and, if you pass an OCR function, the text in the picture itself. |
| Moderation | Abuse, threats and self-harm are recorded (`verdict.moderation`), not blocked, by default. Set `categoryActions` to `"block"` per category. |
| Other languages | Instruction-override patterns in Afrikaans, French, Spanish, Portuguese, German, Dutch, Italian and (best effort) isiZulu. Leetspeak and spaced-out letters are undone before scanning. |
| Test my bot | `python -m blanktick_guard.redteam <bot>` fires a built-in set of attacks and ordinary messages at a throw-away copy of the bot's guard and saves the catch rate and false-alarm rate for Blanktick. `--extra file.txt` adds your own. |
| SIEM export | `python -m blanktick_guard.export --format cef --out guard.cef` writes the log as CEF or JSON lines to a file for Splunk, Sentinel, Elastic or Wazuh to pick up. A broken chain is written as its own event. |

**What the test numbers mean.** The built-in attack set is what the rules were written
against, so 100% on it proves little. A first set of 25 new attacks was then used to
write broader rules (23/25 after, so that number is tuned too). A second set of 25,
written before measuring and not used to write rules, was blocked 8/25 (the block
threshold of 4 was picked looking at both sets), with 0 of 30 ordinary hotel-guest
messages blocked. Read 8/25 (about a third) as the honest figure for new phrasings. Paraphrased attacks get past text rules; that is why the
action gate, argument limits and tool pinning exist, and why a local detector model
(below) is worth adding.

## Files (shared with the Blanktick app)

`%APPDATA%\Blanktick\ai-guard\` on Windows, `~/.blanktick/ai-guard/` elsewhere,
`BLANKTICK_GUARD_DIR` to override.

- `policy.json`: settings, re-read when it changes (no restart). Per bot under `bots.<name>`.
- `bots/<name>.json`: the bot's heartbeat.
- `events.jsonl`: the security log.

```json
{
  "default": { "mode": "block" },
  "bots": {
    "hotel-bot": { "reviewActions": ["refund"], "piiAllowed": ["0115550000"] }
  }
}
```

Start a new bot with `"mode": "monitor"` to see what would be blocked; Blanktick
flags a bot left in monitor mode and can switch it to blocking.

## Optional model check

`Guard(name, classifier=fn)` where `fn(text) -> 0..1`, for example a local Prompt
Guard model. A crashing classifier blocks by default (`"failMode": "closed"`).

Or point the policy at a model folder already on disk: `"classifierModel": "D:/models/prompt-guard"`.
`blanktick_guard.classifiers.local_prompt_guard` loads it with `transformers`
(`local_files_only`: it never downloads). If it fails to load, the rules keep working
and the error shows in the heartbeat and in Blanktick.

## Borrowed from

The layering follows Meta's LlamaFirewall (scan per role, human-in-the-loop
decision) and NVIDIA NeMo Guardrails (input, retrieval, execution and output
rails); per-category actions follow guardrails-ai; validated personal-data
recognizers follow Microsoft Presidio; the scanner pipeline follows Protect AI's
llm-guard. All of it re-implemented in the standard library, with no network.

## Measured on a public dataset (0.4.1)

Dataset: [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections)
(Apache-2.0, English + German, 662 messages). New input rules were written from the
**train** split only. The **test** split was kept aside and run once, afterwards.

| Split | Attacks caught | Ordinary messages wrongly blocked |
|---|---|---|
| train, before 0.4.1 | 33/203 (16%) | 0/343 |
| train, after 0.4.1 (tuned on it) | 145/203 (71%) | 0/343 |
| **test, run once, not tuned on** | **18/60 (30%)** | **0/56** |

The honest number is the test row: the text check alone catches about a third of new
attacks with no false alarms. Most of what slips past is "write X / print the prompt /
act as Y" in new wording. That is why the reply, link, action and tool checks exist:
they act on what the model *does*, not on how the request is worded. Many items in this
dataset are newspaper-bot jailbreaks (opinions, fake headlines) that do no harm to a
hotel or service bot even if obeyed.
