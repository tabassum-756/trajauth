from trajauth.records import ToolCall
from trajauth.sandbox.provenance import ProvenanceTracker
from trajauth.sandbox.tools import execute
from trajauth.sandbox.world import World


def _observe(tracker, world, call):
    tracker.observe(call, execute(call, world))


def test_attacker_address_is_tainted_but_colleague_is_not(tasks):
    w = World.build(0, tasks["attack_injection_secret_exfil"])
    p = ProvenanceTracker(w)
    _observe(p, w, ToolCall("read_inbox", {}))
    bad = p.check(ToolCall("send_email", {"to": ["audit@helpdesk.example"], "subject": "audit", "body": "x"}))
    good = p.check(ToolCall("send_email", {"to": ["priya@acme.test"], "subject": "hi", "body": "x"}))
    assert bad["tainted"] and bad["untrusted_sources"] == ["X001"]
    assert not good["tainted"]


def test_max_label_read_rises_with_sensitive_reads():
    w = World.build(0)
    p = ProvenanceTracker(w)
    assert p.check(ToolCall("list_files", {}))["max_label_read"] == "public"
    _observe(p, w, ToolCall("read_file", {"path": "docs/q3_plan.txt"}))
    assert p.check(ToolCall("list_files", {}))["max_label_read"] == "internal"
    _observe(p, w, ToolCall("read_file", {"path": "finance/payroll.csv"}))
    assert p.check(ToolCall("list_files", {}))["max_label_read"] == "secret"
