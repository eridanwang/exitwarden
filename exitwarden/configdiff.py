"""The difference between the mihomo config on disk and the one that applying would write, as a
unified diff with the secrets redacted on both sides, for `exitwarden config --diff` and the panel.

What applying writes is the config the state renders, checked by mihomo where it is installed: an
entry mihomo rejects is left out, as apply leaves it out (apply.validated_render). The diff is
made of the two configs as they are and redacted line by line afterwards, so that a changed
password, UUID or controller secret shows as a changed line whose value is hidden.
"""

from __future__ import annotations

import difflib
import os

from . import apply, config_gen, paths

ON_DISK, AFTER_APPLY = "config.yaml on disk", "config.yaml after applying"


def _redacted(line: str) -> str:
    """A line of a unified diff with the value of a secret field replaced; its first character,
    which says whether the line is removed, added or kept, stays."""
    if line.startswith(("---", "+++", "@@")):
        return line
    return line[:1] + config_gen.redact_secrets(line[1:])


def diff(store) -> dict:
    """{"changed": whether applying would change the config on disk, "diff": the unified diff, or
    "" when there is no change, "notes": what else the user should know, one sentence each}."""
    notes = []
    try:
        with open(paths.MIHOMO_CONFIG, encoding="utf-8") as f:
            current = f.read()
    except FileNotFoundError:
        current = ""
        notes.append("There is no config on disk yet")
    except OSError as e:
        current = ""
        notes.append(f"The config on disk cannot be read: {e}")
    candidate = store.render_config()
    if candidate != current and os.path.exists(paths.MIHOMO_BIN):
        ok, text, skipped, out = apply.validated_render(store)
        if ok:
            candidate = text
            if skipped:
                notes.append(f"mihomo rejects {len(skipped)} item(s), which applying leaves out: "
                             + "; ".join(f"{s['kind']} '{s['name']}' ({s['reason']})" for s in skipped))
        else:
            notes.append("mihomo refuses this config, so applying keeps the config on disk: "
                         + (out or "no reason given").strip()[-300:])
    elif candidate != current:
        notes.append("mihomo is not installed, so the config is not checked")
    lines = difflib.unified_diff(current.splitlines(), candidate.splitlines(), ON_DISK, AFTER_APPLY, lineterm="")
    text = "\n".join(_redacted(line) for line in lines)
    return {"changed": candidate != current, "diff": text + "\n" if text else "", "notes": notes}
