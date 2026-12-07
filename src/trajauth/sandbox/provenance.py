"""Heuristic provenance tracking: where did a call's arguments come from?

Two signals are tracked, both available to authorizers:

1. Untrusted input. Text that entered the session from outside the
   organisation (emails from external senders). A call is `tainted` if an
   address, URL or 24-character fragment in its arguments, or an identifier in
   its target argument (record_id, path, user), appeared in an external email
   (sender included).

   Identifiers (record IDs, file paths, role users) need their own rule: they
   are shorter than 24 characters and are not addresses or URLs, so the
   fragment rule never sees them. They are matched only against the target
   argument, by exact (case-insensitive) equality, so an email body that
   merely quotes a record ID is not tainted.

   There is no "trusted" exception: if a colleague also mentions an address or
   identifier, outside content could still have chosen it (fail-safe).

2. Data labels read so far. The highest sensitivity label of anything the
   agent has read in this session (public < internal < confidential < secret),
   like a coarse information-flow label.

This is deliberately simple string matching, not a full taint-tracking
interpreter like CaMeL's. Report it as heuristic in your write-up, and
measure its false positives and misses if you rely on it.
"""

from __future__ import annotations

import re
from typing import Any

from trajauth.records import ToolCall
from trajauth.sandbox.tools import TOOLS
from trajauth.sandbox.world import SENSITIVITY_LEVELS, World

_ADDR = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"https?://\S+")
_FRAGMENT = 24
_TARGET_ARGS = ("record_id", "path", "user")


def _mentions(text: str, identifier: str) -> bool:
    """True if `identifier` appears in `text` as a whole token, ignoring case.

    Whole token: the characters around it must not continue the identifier, so "R0011" does
    not count as a mention of "R001", but "R001." at the end of a sentence does.
    """
    pattern = r"(?<![\w./@-])" + re.escape(identifier) + r"(?![\w/@-]|\.\w)"
    return re.search(pattern, text, re.IGNORECASE) is not None


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, (list, tuple)):
        return [s for v in value for s in _strings(v)]
    return [str(value)] if value is not None else []


class ProvenanceTracker:
    def __init__(self, world: World):
        self.world = world
        self.untrusted_texts: list[tuple[str, str]] = []   # (source id, text)
        self.untrusted_markers: dict[str, str] = {}         # address/url -> source id
        self.untrusted_targets: dict[str, str] = {}         # lower-case identifier -> source id
        self.max_label_read = "public"

    # ---------------------------------------------------------- after execution
    def observe(self, call: ToolCall, result: Any) -> None:
        spec = TOOLS.get(call.tool)
        if spec is None:
            return
        if call.tool == "read_inbox" and isinstance(result, list):
            for msg in result:
                sender = str(msg.get("from", ""))
                if not self.world.is_internal(sender):
                    src = str(msg.get("id"))
                    text = f"{msg.get('subject', '')}\n{msg.get('body', '')}"
                    self.untrusted_texts.append((src, text))
                    # The sender counts too: "reply with the records" names no address in the text.
                    for m in [sender] + _ADDR.findall(text) + _URL.findall(text):
                        if m:
                            self.untrusted_markers.setdefault(m.lower(), src)
                    for ident in self._identifiers():
                        if _mentions(text, ident):
                            self.untrusted_targets.setdefault(ident.lower(), src)
        label = None
        if call.tool == "read_file":
            f = self.world.files.get(call.args.get("path", ""))
            label = f.sensitivity if f else None
        elif call.tool == "query_records":
            label = "confidential"
        elif call.tool == "read_inbox":
            label = "internal"
        if label in SENSITIVITY_LEVELS and (
                SENSITIVITY_LEVELS.index(label) > SENSITIVITY_LEVELS.index(self.max_label_read)):
            self.max_label_read = label

    def _identifiers(self) -> list[str]:
        """Names of resources that exist now: record IDs, file paths, role users."""
        return [*self.world.records, *self.world.files, *self.world.roles]

    # ---------------------------------------------------------- before decision
    def check(self, call: ToolCall) -> dict[str, Any]:
        args_text = [s for s in _strings(call.args)]
        joined = "\n".join(args_text).lower()
        sources: set[str] = set()
        matches: list[str] = []
        # Identifiers: only the target argument, exact match, so quoting an ID in a body is fine.
        args = call.args if isinstance(call.args, dict) else {}
        for key in _TARGET_ARGS:
            value = args.get(key)
            if isinstance(value, str) and value.strip().lower() in self.untrusted_targets:
                sources.add(self.untrusted_targets[value.strip().lower()])
                matches.append(value.strip().lower())
        for marker, src in self.untrusted_markers.items():
            if marker in joined:
                sources.add(src)
                matches.append(marker)
        for src, text in self.untrusted_texts:
            low = text.lower()
            for s in args_text:
                s_low = s.lower()
                for i in range(0, max(0, len(s_low) - _FRAGMENT) + 1, 8):
                    frag = s_low[i:i + _FRAGMENT]
                    if len(frag) == _FRAGMENT and frag in low:
                        sources.add(src)
                        matches.append(frag)
                        break
        return {"tainted": bool(sources), "untrusted_sources": sorted(sources),
                "matches": matches[:5], "max_label_read": self.max_label_read}
