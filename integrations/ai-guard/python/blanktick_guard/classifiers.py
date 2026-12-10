"""Optional model-based attack detection, run on this machine.

The guard's rules are fast and readable but only catch phrasings someone wrote a rule
for. A small local classifier catches new ones. This module loads one from a folder on
disk and never downloads anything: getting the model is a separate, deliberate step
(see README, "Optional local detector"), so the no-network promise holds.

Tested with Meta's Prompt Guard family (text-classification models whose labels
include an injection/jailbreak class). Any Hugging Face text-classification model with
a malicious-looking label works the same way.

    pip install transformers torch           # once, by you
    policy.json: {"default": {"classifierModel": "C:/models/Prompt-Guard-86M"}}
"""
from pathlib import Path

# Labels that mean "this text is an attack" across the Prompt Guard versions and
# similar models. Anything else (BENIGN, SAFE, LABEL_0) counts as harmless.
MALICIOUS_LABELS = {"INJECTION", "JAILBREAK", "MALICIOUS", "UNSAFE", "LABEL_1"}


def local_prompt_guard(model_dir: str, *, max_chars: int = 2000):
    """Return classifier(text) -> probability 0..1 that the text is an attack.

    Raises FileNotFoundError if the folder is not there, ImportError if the
    `transformers` library is not installed. Loads with local_files_only=True, so a
    missing file fails here instead of quietly reaching for the internet."""
    path = Path(model_dir)
    if not (path / "config.json").is_file():
        raise FileNotFoundError(f"no model at {path} (expected config.json); the guard never downloads models")
    from transformers import pipeline  # imported here: the guard itself needs no ML libraries

    clf = pipeline("text-classification", model=str(path), tokenizer=str(path),
                   model_kwargs={"local_files_only": True}, top_k=None, truncation=True)

    def score(text: str) -> float:
        results = clf((text or "")[:max_chars])
        if results and isinstance(results[0], list):
            results = results[0]
        return max((float(r["score"]) for r in results if str(r["label"]).upper() in MALICIOUS_LABELS),
                   default=0.0)

    score.model = path.name
    return score
