---
description: Run a Blanktick security check-up of this PC and explain the results
---

Use the security-checkup skill. Run `blanktick_scan` (it takes about 100 seconds, so say so first), then report:

1. The score, together with how many checks ran and how many could not.
2. Critical and High findings first, each with its rule id and Blanktick's fix.
3. What could not be checked on this machine, and why.
4. If stored history exists, what changed since the previous scan.

Do not apply anything during a check-up. If the user then asks you to fix something, follow the
fixing rules in the skill: preview first, say what changes, and only apply if Blanktick allows it.

$ARGUMENTS
