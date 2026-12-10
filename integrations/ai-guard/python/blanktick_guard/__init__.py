"""Blanktick AI Guard: protection for chatbots and AI agents, running inside the bot.

    from blanktick_guard import Guard

    guard = Guard("hotel-bot")

    v = guard.check_input(user_id, text)          # before the model sees a message
    if v.blocked:
        reply(v.safe_reply); return

    ok = guard.check_action(user_id, "order", owner=room_of_user, target=room_in_request)
    if ok.blocked: ...                            # before a tool or business action runs

    out = guard.check_output(user_id, reply_text, secrets=[pin, token])
    send(out.text)                                # leaked secrets are masked

Everything happens on this machine. The guard never opens a network connection: it
reads its policy from, and writes its security log to, a folder the Blanktick app
reads (%APPDATA%\\Blanktick\\ai-guard on Windows). Install Blanktick and the bots
that use this guard show up in it, with what they blocked.
"""
from .guard import (Guard, Verdict, GuardedOutput, ToolCheck, guard_dir, verify_log, image_text_chunks,
                    wrap_untrusted, SPOTLIGHT_NOTE)
from .detect import scan_text, pii_spans, Hit

__all__ = ["Guard", "Verdict", "GuardedOutput", "ToolCheck", "guard_dir", "verify_log", "image_text_chunks", "wrap_untrusted", "SPOTLIGHT_NOTE", "scan_text", "pii_spans", "Hit"]
__version__ = "0.4.1"
