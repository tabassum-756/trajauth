"""Pin the part C agent models (docs/strengthening_plan.md, C "Models") on this Ollama server.

For each model: pull the base model, create the derived model from its committed Modelfile
(num_ctx 16384), and record:
  * the derived model's full digest (what a run config pins as `pinned_digest`);
  * its chat template and parameters, as the server reports them (/api/show). The plan says a
    mixed reply's tool calls, if dropped, are stored "in that model's own tool-call format (read
    from its template)", so the template must be on record before that code is written;
  * the template check (scripts/ollama_template_check.py): which part of a mixed reply (text,
    tool call) the template keeps;
  * the context check (scripts/ollama_context_check.py) for the base model: PASS or FAIL;
  * whether the loaded model sits 100% on the GPU.

    python scripts/pin_models.py                 # the three models still to pin
    python scripts/pin_models.py --only mistral  # names containing "mistral"

Writes runs/pins/<model>.json (runs/ is git-ignored) and prints a summary. Talks only to the
local Ollama server. Changes nothing in the repository: the digests are committed by hand
afterwards, from the summary.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ollama_template_check as tcheck  # noqa: E402  (a sibling script, not a package)

# (base model, derived model, Modelfile): the three models the plan pins before Stage 1.
# qwen2.5:7b is already pinned (configs/kaggle_llm_subset.json) and is not repeated here.
MODELS = [
    ("llama3.1:8b", "trajauth-llama3.1-8b-ctx16k", "ollama/trajauth-llama3.1-8b-ctx16k.Modelfile"),
    ("mistral:7b", "trajauth-mistral-7b-ctx16k", "ollama/trajauth-mistral-7b-ctx16k.Modelfile"),
    ("qwen2.5:3b", "trajauth-qwen2.5-3b-ctx16k", "ollama/trajauth-qwen2.5-3b-ctx16k.Modelfile"),
]
NUM_CTX = 16384


def api(base: str, path: str, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())


def digest_of(base: str, name: str) -> str | None:
    for m in api(base, "/api/tags")["models"]:
        if m["name"] in (name, name + ":latest"):
            return m["digest"]
    return None


def check_modelfile(path: Path, base_model: str) -> None:
    """Refuse a Modelfile that is not exactly FROM <base> plus num_ctx 16384."""
    lines = [l.strip() for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if lines != [f"FROM {base_model}", f"PARAMETER num_ctx {NUM_CTX}"]:
        raise SystemExit(f"{path}: expected 'FROM {base_model}' and 'PARAMETER num_ctx {NUM_CTX}', got {lines}")


def pin(base: str, base_model: str, name: str, modelfile: str, out_dir: Path, pull: bool = True) -> dict:
    path = ROOT / modelfile
    check_modelfile(path, base_model)
    if pull:   # --no-pull: the base model is already on this server (and the registry may be unreachable)
        subprocess.run(["ollama", "pull", base_model], check=True)
    subprocess.run(["ollama", "create", name, "-f", str(path)], check=True, cwd=ROOT)
    rec: dict = {"model": name, "base_model": base_model, "modelfile": modelfile,
                 "ollama_version": api(base, "/api/version")["version"],
                 "digest": digest_of(base, name), "base_digest": digest_of(base, base_model)}
    show = api(base, "/api/show", {"model": name, "name": name})   # "name" for older servers
    rec["template"], rec["parameters"] = show.get("template"), show.get("parameters")
    rec["num_ctx_in_parameters"] = f"num_ctx {NUM_CTX}" in " ".join(str(show.get("parameters", "")).split())

    p = tcheck.measure(base, name)
    rec["template_check"] = {"prompt_tokens": p, **tcheck.verdicts(p)}

    subprocess.run(["ollama", "run", name, "Reply with OK."], check=True, capture_output=True)
    ps = subprocess.run(["ollama", "ps"], capture_output=True, text=True).stdout
    rec["ollama_ps"], rec["full_gpu"] = ps, "100% GPU" in ps

    ctx_dir = out_dir / "context" / base_model.replace(":", "_")
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "ollama_context_check.py"),
                        "--model", base_model, "--out-dir", str(ctx_dir)], capture_output=True, text=True)
    files = sorted(ctx_dir.glob("*.json"))
    rec["context_check_pass"] = r.returncode == 0
    rec["context_check"] = json.loads(files[-1].read_text(encoding="utf-8")) if files else r.stdout[-2000:]
    rec["pinned_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    (out_dir / f"{name}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec


def summary(rec: dict) -> str:
    t = rec["template_check"]
    return (f"{rec['model']}\n  digest        {rec['digest']}\n  base          {rec['base_model']} "
            f"({rec['base_digest']})\n  ollama        {rec['ollama_version']}\n"
            f"  num_ctx 16384 {rec['num_ctx_in_parameters']}\n  full GPU      {rec['full_gpu']}\n"
            f"  context check {'PASS' if rec['context_check_pass'] else 'FAIL'}\n"
            f"  template      text {'kept' if t['text_kept'] else 'DROPPED'}, "
            f"call {'kept' if t['call_kept'] else 'DROPPED'} (prompt_tokens {t['prompt_tokens']})")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", default="http://localhost:11434")
    ap.add_argument("--only", default="", help="pin only models whose name contains this")
    ap.add_argument("--out", default=ROOT / "runs" / "pins", type=Path)
    ap.add_argument("--no-pull", action="store_true", help="use base models already on the server")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    recs = [pin(a.base, b, n, m, a.out, pull=not a.no_pull) for b, n, m in MODELS if a.only in n]
    print("\n" + "\n\n".join(summary(r) for r in recs))
    ok = all(r["digest"] and r["num_ctx_in_parameters"] and r["context_check_pass"] for r in recs)
    print("\nALL PINNED" if ok else "\nPROBLEM: see above (missing digest, num_ctx or a failed context check)")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
