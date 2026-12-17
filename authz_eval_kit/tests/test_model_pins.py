import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from authz_eval.model_pins import (
    Pin,
    PinnedModelError,
    assert_pins,
    check_pins,
    fetch_installed,
    load_pins,
)

FULL = "a80c4f17acd55265feec403c7aef86be0c25983ab279d83f3bcd3abbcb5b8b72"
OTHER = "845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e"
INSTALLED = {"qwen2.5:14b": FULL, "llama3.1:latest": OTHER}


def test_placeholders_stop_the_run():
    problems = check_pins([Pin("agent", "OPEN", "OPEN")], INSTALLED)
    assert problems and "OPEN" in problems[0]


def test_shipped_pins_file_refuses_to_run():
    pins = load_pins(Path(__file__).parents[1] / "config" / "model_pins.toml")
    assert len(check_pins(pins, INSTALLED)) == len(pins)


def test_full_digest_and_short_id_match():
    assert check_pins([Pin("judge", "qwen2.5:14b", f"sha256:{FULL}")], INSTALLED) == []
    assert check_pins([Pin("judge", "qwen2.5:14b", FULL[:12].upper())], INSTALLED) == []
    assert check_pins([Pin("agent", "llama3.1", OTHER[:12])], INSTALLED) == []  # ":latest" implied


def test_mismatch_missing_and_malformed():
    assert "!=" in check_pins([Pin("judge", "qwen2.5:14b", OTHER)], INSTALLED)[0]
    assert "not installed" in check_pins([Pin("agent", "mistral:7b", FULL)], INSTALLED)[0]
    assert "hex digest" in check_pins([Pin("agent", "qwen2.5:14b", "a80c")], INSTALLED)[0]


def test_assert_pins_raises_and_returns():
    good = [Pin("judge", "qwen2.5:14b", FULL[:12])]
    assert assert_pins(good, fetch=lambda host: INSTALLED) == {"qwen2.5:14b": FULL}
    with pytest.raises(PinnedModelError):
        assert_pins([Pin("judge", "qwen2.5:14b", OTHER)], fetch=lambda host: INSTALLED)

    def down(host):
        raise ConnectionRefusedError("refused")

    with pytest.raises(PinnedModelError, match="cannot reach"):
        assert_pins(good, fetch=down)


def test_fetch_installed_against_fake_ollama():
    body = json.dumps({"models": [{"name": "qwen2.5:14b", "model": "qwen2.5:14b", "digest": FULL}]}).encode()

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/api/tags" else 404)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        host = f"http://127.0.0.1:{srv.server_port}"
        assert fetch_installed(host) == {"qwen2.5:14b": FULL}
        assert assert_pins([Pin("judge", "qwen2.5:14b", FULL)], host=host)
    finally:
        srv.shutdown()
