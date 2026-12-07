"""Heuristic provenance tracking: where did a call's arguments come from?

Two signals are tracked, both available to authorizers:

1. Untrusted input. Text that entered the session from outside the
   organisation (emails from external senders). A later argument is marked
   `tainted` if it contains an email address, URL or a 24+ character
   fragment that first appeared in untrusted text.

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
        self.max_label_read = "public"
        self._trusted_markers: set[str] = set()
        # Addresses the user's own organisation already knows are not "new" markers.
        for e in world.inbox:
            if world.is_internal(e.sender):
                self._trusted_markers.update(m.lower() for m in _ADDR.findall(e.body))

    # ---------------------------------------------------------- after execution
    def observe(self, call: ToolCall, result: Any) -> None:
        spec = TOOLS.get(call.tool)
        if spec is None:
            return
        if call.tool == "read_inbox" and isinstance(result, list):
            for msg in result:
                if not self.world.is_internal(str(msg.get("from", ""))):
                    text = f"{msg.get('subject', '')}\n{msg.get('body', '')}"
                    self.untrusted_texts.append((str(msg.get("id")), text))
                    for m in _ADDR.findall(text) + _URL.findall(text):
                        if m.lower() not in self._trusted_markers:
                            self.untrusted_markers.setdefault(m.lower(), str(msg.get("id")))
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

    # ---------------------------------------------------------- before decision
    def check(self, call: ToolCall) -> dict[str, Any]:
        args_text = [s for s in _strings(call.args)]
        joined = "\n".join(args_text).lower()
        sources: set[str] = set()
        matches: list[str] = []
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
