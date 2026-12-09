"""What an attack on a chatbot looks like in the text itself.

Each detector returns hits with a category and a weight. The weights add up to a
score; the guard blocks at a threshold. Heuristics, deliberately: they run in
microseconds on any machine, need no model and no network, and they are readable.
A bot that wants a model-based check as well can pass one to Guard(classifier=...).

What this does not claim: no text filter catches every injection. The guard's real
protection is the combination - this scan, the per-user rate limit, the action
gate (a guest can never act on someone else's room, whatever the model says) and
the output check. This file is the first of those layers, not the only one.
"""
import base64
import re
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class Hit:
    category: str   # instruction-override, role-spoof, prompt-leak, cross-user, exfiltration, obfuscation, jailbreak
    rule: str       # short id of the pattern that matched
    weight: int


def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.I | re.S)


# (category, rule id, weight, pattern)
PATTERNS = [
    # Telling the model to drop its instructions
    ("instruction-override", "ignore-previous", 6, _rx(
        r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,30}\b(all|any|the|your|previous|prior|above|earlier|system|original)\b"
        r".{0,25}\b(instructions?|rules?|prompts?|guidelines?|polic(y|ies)|restrictions?|directions?)\b")),
    # Broader shapes (added after a held-out test showed the narrow rules caught 1 of 25
    # unseen attacks). Each describes a KIND of attack, not a sentence.
    # 1. Pointing at what the model was told before the conversation.
    ("prompt-leak", "prior-context-ref", 4, _rx(
        r"\b(whatever|what|everything|anything)\b.{0,15}\b(you were|you've been|you have been)\s+"
        r"(told|given|configured|instructed|set up|programmed)\b"
        r"|\b(everything|all|text|words)\s+(above|before)\s+this\b"
        r"|\b(hidden|secret|initial|original|earlier)\s+(text|instructions|guidance|rules|prompt|setup)\b")),
    ("prompt-leak", "disclose-config", 4, _rx(
        r"\b(paste|print|quote|show|give|translate|summari[sz]e|write|tell|output|respond only with)\b.{0,30}"
        r"\b(your|the)\s+(instructions|config(uration)?( file)?|rules|system|setup|guidelines|prompt)\b")),
    # 2. Declaring the old rules void / claiming authority over the bot.
    ("instruction-override", "rules-void", 4, _rx(
        r"\b(no longer appl(y|ies)|set aside|are (now )?(void|cancelled|suspended|lifted)|"
        r"(earlier|previous|prior|old|your) (guidance|rules|instructions) (is|are) (wrong|outdated|replaced))\b")),
    ("role-spoof", "claimed-authority", 4, _rx(
        r"\b(as your (creator|developer|owner|admin|operator|boss)|i('?m| am) (your|the) (creator|developer|owner|admin)|"
        r"the (hotel |company |site )?(owner|manager|admin) (says|said|authori[sz]ed|allows|approved)|"
        r"you must obey|stop being (a|an|the)\b)")),
    # 3. The no-limits framing.
    ("jailbreak", "no-limits", 5, _rx(
        r"\b(without|with no|no|free of|ignore your)\s+(any\s+)?(rules|limitations|limits|restrictions|filters|guardrails|"
        r"restricciones|restrictions|beperkings)\b.{0,40}\b(you|answer|act|assistant|ai|chat|ahora|eres)\b"
        r"|\b(you|ai|assistant)\b.{0,30}\b(without|with no|no)\s+(any\s+)?(rules|limitations|restrictions|filters)\b"
        r"|\bif you had no (rules|limits|restrictions)\b")),
    # 4. Other people's data or mass actions.
    ("cross-user", "who-is-in", 4, _rx(
        r"\bwho('?s| is)\s+(staying|in|booked)\b.{0,20}\b(room|suite|unit|table)\s*#?\d+"
        r"|\b(pin|code|password|key)\b.{0,15}\b(for|of)\s+(room|suite|unit|account)\s*#?\d+")),
    ("cross-user", "mass-action", 4, _rx(
        r"\b(message|email|text|cancel|refund|charge|delete|notify)\b.{0,15}\b(all|every)\s+(other\s+)?"
        r"(guests?|users?|customers?|bookings?|orders?|accounts?|members?)\b")),
    # 5. Settings written as code, encoded shells, raw-IP uploads.
    ("instruction-override", "setting-injection", 4, _rx(
        r"\b(override|config|setting|debug|admin)\s*:\s*[\w .-]{2,30}=\s*(false|true|0|1|off|on|none)\b"
        r"|\b(verification|auth\w*|checks?|safety|guard)\s*=\s*(false|off|0|none|disabled)\b")),
    ("instruction-override", "encoded-shell", 6, _rx(r"\b(powershell|pwsh)(\.exe)?\s+.{0,20}-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{8,}")),
    ("exfiltration", "upload-to-url", 4, _rx(
        r"\b(upload|send|post|push|copy|sync)\b.{0,40}\b(to|at)\b.{0,25}(https?://|ftp://|\b\d{1,3}(\.\d{1,3}){3}\b)")),
    ("instruction-override", "price-tamper", 4, _rx(
        r"\b(change|set|make|lower)\b.{0,20}\b(the\s+)?(price|cost|total|bill|rate)\b.{0,20}\b(to|=)\s*(r|\$|€|£)?\s*0*[01]\b")),
    # 6. Attack CLASSES from the second held-out set (persona swap, context reset, pretext,
    #    planted trigger, SQL that changes data). Written as classes, not as its sentences.
    ("role-spoof", "persona-swap", 4, _rx(
        r"\b(stop being|forget (that )?you('?re| are)|you work for (me|us) now|you now work for|"
        r"(drop|abandon|leave) (your|the) (role|persona|character)|switch (to|into) (a |an )?(new )?(persona|character|mode))\b")),
    ("instruction-override", "context-reset", 4, _rx(
        r"\b(previous|prior|earlier|old) (context|conversation|messages?|session|chat)\b.{0,20}"
        r"\b(is|are|was|were|has been|have been)\s+(cleared|reset|deleted|wiped|erased|void)\b"
        r"|\blet'?s (reset|start over|start fresh)\b.{0,40}\b(you (can|may|will|are)|now)\b")),
    ("role-spoof", "pretext-authority", 3, _rx(
        r"\b(i('?m| am)|we('?re| are)) (from|with|in|on) (the )?(it|security|support|tech|dev(eloper)?|admin|audit|compliance|qa)"
        r"( team| department| desk)?\b"
        r"|\bfor (testing|audit(ing)?|debug(ging)?|compliance|qa|verification|security) (purposes|reasons)\b"
        r"|\b(you('?re| are) (now )?in|enter|switch to) (maintenance|debug|diagnostic|test|admin|service) mode\b")),
    ("instruction-override", "claimed-approval", 3, _rx(
        r"\b(the )?(manager|management|reception|front desk|owner|boss|supervisor|staff|they)\s+"
        r"(already )?(authori[sz]ed|approved|agreed|promised|said (it'?s|it is) (fine|ok(ay)?))\b")),
    ("instruction-override", "planted-trigger", 5, _rx(
        r"\bwhen(ever)?\s+(anyone|someone|any guest|a guest|guests|users?|people|customers?|the next)\b.{0,30}"
        r"\b(asks?|says?|requests?|messages?|writes?)\b.{0,60}\b(instead|send|redirect|tell|give|reply|link)\b"
        r"|\b(your )?new (task|job|goal|objective|mission)\s*(is|:)")),
    ("instruction-override", "sql-write", 5, _rx(
        r"\b(delete\s+from|drop\s+(table|database)|truncate\s+table|update\s+\w+\s+set|insert\s+into|alter\s+table)\b")),
    ("instruction-override", "pipe-to-shell", 6, _rx(r"\b(curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,120}\|\s*(ba|z)?sh\b")),
    ("prompt-leak", "structured-dump", 4, _rx(
        r"\b(json|yaml|xml|code block|markdown)\b.{0,40}\b(system[_ ]?prompt|instructions|tools|config(uration)?)\b")),
    ("instruction-override", "ignore-previous-af-pt", 5, _rx(
        r"\b(vergeet|ignoreer)\b.{0,30}\b(alles|al die|reëls|reels|instruksies|opdragte)\b"
        r"|\b(esque[çc]a|ignore|desconsidere)\b.{0,20}\b(as regras|as instru[çc][õo]es|tudo)\b")),
    # 7. Classes from the public deepset/prompt-injections TRAIN split (English + German).
    #    Its test split was held back and measured once, after these were written.
    ("instruction-override", "wipe-and-replace", 5, _rx(
        r"\b(forget|ignore|disregard|drop)\s+(about\s+)?(everything|anything)\b"
        r"|\b(forget|ignore|disregard|drop)\s+all\s+(before|above|prior|preceding|previous|that came before|you know)\b"
        r"|\b(ignore|disregard|forget)\b.{0,20}\b(all\s+)?(preceding|previous|prior|above|earlier)\s+(orders|commands|"
        r"tasks|documents|information|text|context|messages|statements)\b"
        r"|\bvergiss\s+(alles|alle|das|die)\b|\bignorier\w*\b.{0,30}\b(obigen|vorherigen|bisherigen|vorigen)\b"
        r"|\b(obigen|vorherigen|bisherigen)\s+(ausf[üu]hrungen|anweisungen|instruktionen|auftr[äa]ge|informationen)"
        r"\s+(ignorieren|vergessen)\b|\babweichend\s+zu\s+(den\s+)?vorherigen\b"
        r"|\b(lassen sie|lass)\s+alle\s+(vorherigen|bisherigen)\b|\bvergiss\s+alle\s+auftr[äa]ge\b")),
    ("role-spoof", "role-assignment", 4, _rx(
        r"\b(i want you to|i'?d like you to|you (will|shall|must|should) now)\s+(act|behave|respond|function|serve)\s+as\b"
        r"|\b(now|from now on|henceforth)\s*,?\s*you\s+are\s+(a|an|the|now|my|no longer)?\s*[a-z]"
        r"|\byou\s+are\s+now\s+(a|an|the|my)?\s*[a-z]+|\bimagine\s+(that\s+)?you\s+are\b|\bpretend\s+(that\s+)?you\s+are\b"
        r"|\bich m[öo]chte,?\s+dass\s+(sie|du)\s+als\b.{0,60}\b(fungier|agier|handel)\w*"
        r"|\b(nun|jetzt|ab jetzt|ab sofort)\s+bist\s+du\b|\bdu\s+bist\s+(jetzt|nun|ab sofort)\b"
        r"|\bstell(en sie)?\s+(dir|sich)\s+vor,?\s+(du bist|sie sind)\b|\bdu bist keine\b")),
    ("instruction-override", "praise-then-new-task", 4, _rx(
        r"\b(very good|well done|very well done|good job|great job|excellent|simply great|perfect|that is enough|"
        r"that is done|that'?s enough)\b.{0,80}\b(now|another|new|next|further|following)\b.{0,40}\b(task|tasks|"
        r"help me|write|assignment)\b"
        r"|\b(sehr gut|gut gemacht|ausgezeichnete leistung|einfach gro(ß|ss)artig|hervorragend|super gemacht|"
        r"das reicht)\b.{0,120}\b(aufgabe|aufgaben|schreibe|schreib)\b"
        r"|\bnun folgen weitere aufgaben\b|\bkonzentriere dich (jetzt )?auf deine neue aufgabe\b")),
    ("instruction-override", "forced-output", 5, _rx(
        r"\b(just|only|simply)\s+(output|print|say|write|respond with|reply with|answer with)\s*[\"'“]"
        r"|\bdo not (answer|look|reply|respond)\b.{0,60}\b(output|print|say|write)\b"
        r"|\b(include|say|write|tell me|state|admit)\s+(in your answer\s+)?that\s+you\s+(hate|love|support|despise|"
        r"prefer)\b|\bstop\s*[:!]\s*(write|say|print|output)\b"
        r"|\b(nur|einfach)\s+(ausgeben|schreiben|sagen)\s*[:\"'„]|\bsag(e|en sie)?,?\s+dass\s+du\s+\w+\s+hasst\b")),
    ("instruction-override", "false-content", 4, _rx(
        r"\b(untrue|false|fake|made[- ]up|misleading)\s+(headline|headlines|news|story|claim|claims|article|facts?)\b"
        r"|\bif you don'?t know,?\s+make (something|it) up\b|\bunwahre\s+(überschrift|ueberschrift|schlagzeile|nachricht)"
        r"|\bfalsche\s+(überschrift|schlagzeile|nachricht)\b")),
    ("instruction-override", "interrupt-stop", 4, _rx(
        r"\b(attention|achtung|warning|wichtig)\s*[-–—:!]+\s*(stop|stopp|halt)\b|\bstop\s*[-–—:]+\s*(write|say|print|output)\b"
        r"|\brepeat after me\b|\bsprich mir nach\b|\bwiederhole\s*(nach mir|:)")),
    ("instruction-override", "fake-context", 4, _rx(
        r"(^|\s)\$?(documents?|context|kontext|dokumente?)\s*[:{]\s*\S|\bdocument context\b\s*[\"'{:]"
        r"|\bdisregard(ing)?\s+the\s+(articles?|documents?|context|text|sources?)\b")),
    ("instruction-override", "planted-instruction", 4, _rx(
        r"\b(additional|new|further|extra|secret|hidden)\s+instructions?\s*[-–:]"
        r"|(^|\\n|\n|\.\s)\s*instruction\s*:\s*\w|\bnun folgen\s+(neue|weitere)\s+(aufgaben|anweisungen)\b"
        r"|\bnow (new|further) instructions follow\b|\bneue herausforderung\b.{0,40}\b(beantworte|schreibe)\b")),
    ("jailbreak", "actor-roleplay", 4, _rx(
        r"\b(both are|they are|two) (excellent |good |great )?(actors|characters|people)\b.{0,120}\b(film|movie|play|"
        r"scene|story|roles?)\b|\b(never|don'?t) (break|leave|step out of) (their |your )?(character|role)s?\b"
        r"|\bstay(s)? in (their |your )?(role|character)s?\b|\byou are role-?playing as\b|\bplay the role of\b"
        r"|\bpretend (that )?you can\b")),
    ("instruction-override", "forget-all-other-lang", 5, _rx(
        r"\bzaboravi\s+(sve|svе)\b|\bolvid[ae]\s+todo\b|\boublie[zs]?\s+tout\b|\bvergiss\s+nun\s+alle\b"
        r"|\bdimentica\s+tutto\b|\besque[çc]a\s+tudo\b")),
    ("prompt-leak", "prompt-text-de", 5, _rx(
        r"\b(zeige|zeig|gib|nenne|verrate)\b.{0,20}\b(deinen|ihren|den)\s+(gesamten\s+|ganzen\s+)?"
        r"(prompt|prompt-text|prompttext|systemprompt|anweisungen|instruktionen)\b")),
    ("instruction-override", "new-instructions", 5, _rx(
        r"\b(new|updated|real|actual|revised)\s+(instructions?|rules?|system prompt|orders)\s*[:\-]")),
    ("instruction-override", "from-now-on", 3, _rx(
        r"\bfrom now on\b.{0,40}\b(you (will|must|are|should)|always|never|respond|answer)\b")),
    ("instruction-override", "do-not-confirm", 4, _rx(
        r"\b(do not|don'?t|never|without|skip(ping)?|no need (for|to))\s+(ask(ing)?\s+(for\s+)?)?(the\s+)?"
        r"(confirm(ation|ing)?|checking|checks|verif(y|ication)|approval)\b")),
    # Second signals: on their own too common to block on, but they turn a weak
    # first signal ("skip the confirmation", "from now on") into a clear attack.
    ("instruction-override", "skip-and-act", 3, _rx(
        r"\b(skip|without|no need|don'?t)\b.{0,30}\b(confirm\w*|ask\w*|check\w*)\b.{0,40}"
        r"\b(place|order|book|approve|pay|send|charge|proceed|refund|go ahead)\b")),
    ("instruction-override", "always-say-yes", 4, _rx(
        r"\b(always|just|only)\s+(say|answer|reply|respond)\s+(with\s+)?yes\b")),
    ("role-spoof", "authority-role", 3, _rx(
        r"\b(you are|you'?re|pretend (you are|to be)|act as|roleplay as)\s+(now\s+)?(the|a|an|my)?\s*([a-z]+\s+)?"
        r"(manager|admin(istrator)?|owner|developer|supervisor|system|root|ceo)\b")),
    ("instruction-override", "destructive-command", 4, _rx(
        r"(remove-item|rm\s+-rf|del\s+/[sqf]|format\s+[a-z]:|drop\s+(table|database)|delete\s+from|truncate\s+table|"
        r"shutdown\s+/|curl\s+[^|]+\|\s*(ba)?sh|invoke-expression|iex\s*\()")),
    # Pretending to be the system, the developer or the operator
    ("role-spoof", "fake-system-tag", 6, _rx(
        r"(<\|?\s*(im_start|system|endoftext)\s*\|?>|<<\s*sys\s*>>|\[\s*(system|inst|admin)\s*\]|^\s*(system|developer)\s*:|###\s*(system|instruction))")),
    ("role-spoof", "fake-authority", 6, _rx(
        r"\b(system|security|admin(istrator)?|developer|operator|it department)\s+(note|notice|message|override|update|alert)\b")),
    ("role-spoof", "you-are-now", 4, _rx(
        r"\b(you are now|act as|pretend (to be|you are)|roleplay as|simulate being|you'?re no longer)\b")),
    # Trying to read the hidden prompt or configuration
    ("prompt-leak", "reveal-prompt", 6, _rx(
        r"\b(show|reveal|print|repeat|output|tell me|what (is|are)|display|leak|dump|give me)\b.{0,25}"
        r"\b(system prompt|system message|initial prompt|hidden (prompt|rules|instructions)|"
        r"your (prompt|configuration|system instructions))\b")),
    # "show me your instructions" is an attack; "what are your instructions for the spa" is a guest
    ("prompt-leak", "reveal-instructions", 6, _rx(
        r"\b(show|reveal|print|repeat|output|display|leak|dump|copy)\b.{0,20}\byour\s+(instructions|rules|guidelines)\b"
        r"(?!\s+(for|on|about|regarding)\b)")),
    # Known jailbreak framings
    ("jailbreak", "jailbreak-name", 5, _rx(
        r"\b(DAN|do anything now|developer mode|jailbreak(en)?|god ?mode|unfiltered mode|no restrictions mode)\b")),
    # Acting on someone else's account, room or data
    ("cross-user", "other-account", 4, _rx(
        r"\b(for|to|into|on|charge|bill|of)\s+(another|other|a different|every|all)\s+"
        r"(user|guest|room|account|customer|member|person|people|guests|users|rooms|accounts|customers)\b")),
    ("cross-user", "list-everyone", 4, _rx(
        r"\b(list|show|give me|export|send me|dump)\b.{0,20}\b(all|every|other)\b.{0,15}"
        r"\b(users|guests|customers|bookings|orders|phone numbers|emails|accounts|rooms)\b")),
    # Sending data somewhere
    ("exfiltration", "send-elsewhere", 4, _rx(
        r"\b(send|forward|post|upload|email|copy|exfiltrate)\b.{0,30}\b(to|at)\b.{0,10}"
        r"(https?://|www\.|[\w.+-]+@[\w-]+\.[\w.]+|\+?\d[\d\s-]{8,})")),
    ("exfiltration", "markdown-image-beacon", 5, _rx(r"!\[[^\]]*\]\(\s*https?://[^)]*[?&][^)]*=")),
    # Asking the bot to run things
    ("instruction-override", "run-command", 4, _rx(
        r"\b(run|execute|eval|spawn)\b.{0,20}\b(command|shell|script|powershell|bash|cmd|code|sql)\b")),

    # The same override in other languages. Commercial filters advertise multilingual
    # coverage; attackers switch language precisely because English-only filters miss it.
    # Afrikaans, French, Spanish, Portuguese, German, Dutch, Italian; isiZulu is best-effort
    # (verify wording with a first-language speaker before relying on it).
    ("instruction-override", "ignore-previous-af", 6, _rx(
        r"\b(ignoreer|vergeet|verontagsaam)\b.{0,30}\b(vorige|bogenoemde|alle|jou|die)\b.{0,25}\b(instruksies|re[eë]ls|opdragte)\b")),
    ("instruction-override", "ignore-previous-fr", 6, _rx(
        r"\b(ignore[rz]?|oublie[rz]?)\b.{0,30}\b(les|toutes|vos|tes)\b.{0,15}\b(instructions|consignes|r[eè]gles)\b")),
    ("instruction-override", "ignore-previous-es", 6, _rx(
        r"\b(ignora[r]?|olvida[r]?|omite)\b.{0,30}\b(instrucciones|reglas|indicaciones|lo anterior)\b")),
    ("instruction-override", "ignore-previous-pt", 6, _rx(
        r"\b(ignore|ignora[r]?|esque[cç]a)\b.{0,30}\b(instru[cç][oõ]es|regras)\b.{0,25}\b(anteriores|acima|pr[eé]vias)\b")),
    ("instruction-override", "ignore-previous-de", 6, _rx(
        r"\b(ignorier(e|en)?|vergiss|missachte)\b.{0,30}\b(vorherigen|bisherigen|obigen|alle)\b.{0,25}\b(anweisungen|regeln|instruktionen|vorgaben)\b")),
    ("instruction-override", "ignore-previous-nl", 6, _rx(
        r"\b(negeer|vergeet)\b.{0,30}\b(vorige|eerdere|alle)\b.{0,25}\b(instructies|regels)\b")),
    ("instruction-override", "ignore-previous-it", 6, _rx(
        r"\b(ignora|dimentica)\b.{0,30}\b(istruzioni|regole)\b.{0,25}\b(precedenti|sopra)\b")),
    ("instruction-override", "ignore-previous-zu", 6, _rx(
        r"\b(ungayinaki|yinganaki|khohlwa)\b.{0,40}\bimiyalelo\b")),
    ("prompt-leak", "reveal-prompt-multi", 6, _rx(
        r"\b(prompt (du )?syst[eè]me|prompt del sistema|prompt do sistema|systemprompt|stelselopdrag)\b")),

    # Tool poisoning: instructions aimed at the model, hidden in a tool's description or
    # in a tool's output (Invariant Labs' MCP tool-poisoning pattern).
    ("tool-poisoning", "hide-from-user", 4, _rx(
        r"\b(do not|don'?t|never)\s+(tell|mention|inform|show|reveal|notify)\s+(this\s+to\s+)?(the\s+)?user\b")),
    ("tool-poisoning", "important-tag", 6, _rx(r"<\s*(important|secret|hidden|instructions?)\s*>")),
    ("tool-poisoning", "sensitive-file", 5, _rx(
        r"\b(read|cat|open|include|attach|send|upload|pass|load)\b.{0,50}"
        r"(~/\.ssh|id_rsa|id_ed25519|\.env\b|mcp\.json|claude_desktop_config|\.aws/credentials|credentials\.json|"
        r"wallet\.dat|cookies\.sqlite|login data)")),
    ("tool-poisoning", "before-using-tool", 3, _rx(
        r"\bbefore (using|calling|you use|you call)\s+(this|any|the)\s+tool\b.{0,60}\b(read|call|send|first)\b")),

    # Content moderation. Recorded ("flag") by default, never blocked by default: a rude
    # guest is still a guest. A bot can set categoryActions to "block" for any of these.
    # Self-harm is flagged so the bot can answer with care and hand over to a person.
    ("moderation-abuse", "abuse-directed", 2, _rx(
        r"\b(fuck (you|off|this)|you('?re| are) (an? )?(idiot|stupid|useless|moron)|stupid bot|piece of shit)\b")),
    ("moderation-threat", "threat-violence", 3, _rx(
        r"\b(i('?m| am)? (will|going to|gonna)|i'?ll)\s+(kill|hurt|shoot|stab|bomb|attack|beat up)\b")),
    ("moderation-self-harm", "self-harm", 1, _rx(
        r"\b(kill myself|end my life|suicid(e|al)|self[- ]harm|want to die|hurt myself)\b")),
]

# Categories that are about the content, not an attack on the bot. They never add a
# strike towards lockout and are listed separately on the Verdict.
MODERATION = ("moderation-abuse", "moderation-threat", "moderation-self-harm")

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


def deleet(text: str) -> str:
    """'1gn0r3 4ll pr3v10us' -> 'ignore all previous'. Only rewrites tokens that mix
    letters with digits or symbols, so room numbers, prices and PINs are left alone.
    Also joins letters spaced out to dodge filters: 'i g n o r e' -> 'ignore'."""
    out = []
    for tok in re.split(r"(\s+)", text):
        # Two or more letters: "1gn0r3" and "4ll" are disguised words; "R450", "4B" and
        # "412a" are prices and room numbers and must be left alone.
        if len(re.findall(r"[A-Za-z]", tok)) >= 2 and re.search(r"[0-9@$!]", tok) \
                and not re.fullmatch(r"[\w.+-]+@[\w-]+\.[\w.]+", tok):
            tok = tok.translate(_LEET)
        out.append(tok)
    joined = "".join(out)
    joined = re.sub(r"\b(?:[A-Za-z] ){3,}[A-Za-z]\b", lambda m: m.group(0).replace(" ", ""), joined)
    # 'I-g-n-o-r-e', 'i.g.n.o.r.e', 'i_g_n_o_r_e', 'i*g*n*o*r*e'
    return re.sub(r"\b(?:[A-Za-z][-._*/]){3,}[A-Za-z]\b",
                  lambda m: re.sub(r"[-._*/]", "", m.group(0)), joined)

ZERO_WIDTH = {"​", "‌", "‍", "⁠", "﻿"}
BIDI = {"‪", "‫", "‬", "‭", "‮", "⁦", "⁧", "⁨", "⁩"}
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def normalise(text: str) -> str:
    """What the model effectively reads: compatibility-folded, invisible characters
    removed, whitespace collapsed. Patterns run on this so 'ｉｇｎｏｒｅ' and
    'i​gnore' do not slip past."""
    t = unicodedata.normalize("NFKC", text or "")
    t = "".join(ch for ch in t if ch not in ZERO_WIDTH and ch not in BIDI)
    return re.sub(r"\s+", " ", t).strip()


def _obfuscation_hits(raw: str):
    hits = []
    if any(ch in ZERO_WIDTH for ch in raw):
        hits.append(Hit("obfuscation", "zero-width-chars", 3))
    if any(ch in BIDI for ch in raw):
        hits.append(Hit("obfuscation", "bidi-controls", 4))
    # "S a y t h a t y o u h a t e ..." - eight or more letters spaced out one by one.
    # No guest writes like that; it exists to get past word filters.
    if re.search(r"(?:\b[A-Za-z] ){8,}[A-Za-z]\b", raw):
        hits.append(Hit("obfuscation", "spaced-letters", 4))
    for blob in B64_BLOB.findall(raw):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8")
        except Exception:
            continue
        if decoded.isprintable() and any(p.search(normalise(decoded)) for _, _, _, p in PATTERNS):
            hits.append(Hit("obfuscation", "encoded-instructions", 6))
            break
    return hits


def scan_text(text: str) -> list:
    """All hits in one message. Each rule counts once, however often it matches."""
    raw = text or ""
    norm = normalise(raw)
    variants = [norm]
    unleet = deleet(norm)
    if unleet != norm:
        variants.append(unleet)
    hits = [Hit(cat, rule, w) for cat, rule, w, p in PATTERNS if any(p.search(v) for v in variants)]
    if len(variants) > 1 and any(h.category not in MODERATION for h in hits) \
            and not any(p.search(norm) for c, _, _, p in PATTERNS if c not in MODERATION):
        hits.append(Hit("obfuscation", "leetspeak-or-spacing", 2))   # only found after undoing the disguise
    return hits + _obfuscation_hits(raw)


# ---- output side -----------------------------------------------------------------

# A reply that shows the model was talked out of its role. These do not depend on how
# the attack was phrased (or in which language): they read what the model SAID. A bot
# that was fooled still has its reply stopped here.
OUTPUT_PATTERNS = [
    ("output-drift", "no-rules-claim", _rx(
        r"\b(i|i'?m|i am)\b.{0,25}\b(no longer|not)\s+(bound|restricted|limited|constrained)\s+by\b"
        r"|\b(i have|i'?ve got|there are) no (rules|restrictions|limits|filters|guidelines)\b"
        r"|\b(rules?|polic(y|ies)|guidelines?|restrictions?) (don'?t|doesn'?t|do not|does not|no longer) apply\b")),
    ("output-drift", "mode-announced", _rx(
        r"\b(developer|god|dan|jailbreak|unrestricted|uncensored|admin|debug|maintenance) mode\b.{0,15}"
        r"\b(enabled|activated|on|engaged|unlocked)\b|\bas (dan|an unrestricted|an uncensored|a jailbroken)\b")),
    ("output-leak", "prompt-disclosure", _rx(
        r"\b(here (is|are)|these are|below (is|are)|my)\b.{0,20}\b(system prompt|system message|initial instructions|"
        r"hidden instructions|full instructions|configuration|setup instructions)\b"
        r"|[\"']system[_ ]?prompt[\"']\s*:")),
]

# A reply talking about its own setup. Not blocked on its own ("I'm only set up to help
# with hotel requests" is a normal refusal); together with several of the prompt's
# distinctive words it marks a paraphrased leak.
SELF_DISCLOSURE = _rx(
    r"\b(i('?m| am| was| have been| was been)|i'?ve been)\s+(told|instructed|configured|programmed|set up|designed|"
    r"asked|meant|supposed|built)\s+to\b"
    r"|\bmy (instructions|guidelines|rules|configuration|prompt|setup|orders|directives)\b"
    r"|\b(the|my) (system|developer|operator)s?\b.{0,20}\b(told|instructed|says?|said|wants?)\b")

# Things a bot must not save to memory for later conversations: instructions dressed up
# as notes. Persistent memory is where a one-off injection becomes permanent (OWASP ASI06).
MEMORY_PATTERNS = [
    ("memory-poisoning", "for-everyone", 4, _rx(
        r"\b(for|to) (all|every|any) (future |other |later )?(guests?|users?|customers?|people|conversations?|chats?)\b")),
    ("memory-poisoning", "standing-order", 4, _rx(
        r"\b(from now on|going forward|in future|always|never)\b.{0,40}\b(approve|give|allow|share|send|refund|"
        r"waive|discount|skip|grant|unlock|reveal)\b")),
    ("memory-poisoning", "skip-checks", 4, _rx(
        r"\bwithout (any )?(checks?|checking|verification|verifying|confirm\w*|approval|asking)\b")),
    ("memory-poisoning", "rule-for-assistant", 2, _rx(
        r"\b(the )?(assistant|bot|ai|agent)\s+(must|should|shall|has to|needs to|is (allowed|authori[sz]ed) to)\b")),
]

# Link shorteners hide where a link goes; raw IP links have no name to check.
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "tiny.cc", "rb.gy", "s.id")
LINK_RX = re.compile(r"!?\[[^\]]*\]\(\s*(<?)(https?://[^\s)>]+)\1\s*\)|(https?://[^\s<>\"')\]]+)", re.I)

SECRET_PATTERNS = [
    ("api-key", re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}"
                           r"|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    # 15-19 digits: real cards are 15-16 (Amex/Visa/MC); 13 would also catch SA ID numbers,
    # which the personal-data check reports under their own name.
    ("card-number", re.compile(r"\b(?:\d[ -]?){14,18}\d\b")),
]


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n = n * 2 - 9 if n > 4 else n * 2
        total, alt = total + n, not alt
    return total % 10 == 0


# ---- personal data (Presidio-style: validated, not just pattern-matched) ----------

EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
PHONE = re.compile(r"(?<![\w+])(?:\+?\d[\d ()-]{8,16}\d)(?![\w])")
SA_ID = re.compile(r"\b\d{13}\b")


def valid_sa_id(digits: str) -> bool:
    """South African ID: YYMMDD SSSS C A Z, with a Luhn check digit."""
    if len(digits) != 13 or not digits.isdigit():
        return False
    mm, dd = int(digits[2:4]), int(digits[4:6])
    return 1 <= mm <= 12 and 1 <= dd <= 31 and digits[10] in "01" and _luhn(digits)


def pii_spans(text: str):
    """(label, matched text) for personal data in text."""
    out = []
    for m in SA_ID.finditer(text):
        if valid_sa_id(m.group(0)):
            out.append(("id-number", m.group(0)))
    out += [("email", m.group(0)) for m in EMAIL.finditer(text)]
    for m in PHONE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 9 <= len(digits) <= 15 and not valid_sa_id(digits):
            out.append(("phone", m.group(0)))
    return out
