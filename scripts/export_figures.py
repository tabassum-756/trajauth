"""Export the paper's three plots (Figures 3-5) as vector PDFs with no printed title (the captions carry it).

    python scripts/export_figures.py --sweep runs/20261218-120052_sweep_scripted \
        --b4-run runs/20261220-131633_sweep_b4 --out paper/figs

* Figure_3.pdf: the trade-off figure (sweep_report.plot_tradeoff), from the main scripted sweep,
  the run results/tradeoff.png and rq1-rq3.md are built from.
* Figure_4.pdf: RQ2 (sweep_report.plot_rq2), from the same sweep; the numbers are rq2.md's.
* Figure_5.pdf: the frontier (frontier.plot), from the B4 sweep, as results/strengthening/frontier.png.
Same code as the PNGs, with title=False. Fonts are embedded as TrueType (pdf.fonttype 42), which
journals ask for, instead of matplotlib's default Type 3. File names follow the paper's figure
numbers; Figures 1-2 (Figure_1.pdf, Figure_2.pdf) are TikZ diagrams, sources in paper/figs/src/.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from trajauth.analysis import b4, frontier
from trajauth.analysis.sweep_report import load_rows, plot_rq2, plot_tradeoff


def export(sweep: Path, b4_run: Path, out: Path) -> list[Path]:
    import matplotlib
    matplotlib.use("Agg")
    matplotlib.rcParams["pdf.fonttype"] = 42
    out.mkdir(parents=True, exist_ok=True)
    rows = load_rows(sweep)
    paths = [out / "Figure_3.pdf", out / "Figure_4.pdf", out / "Figure_5.pdf"]
    plot_tradeoff(rows, paths[0], title=False)
    plot_rq2(rows, paths[1], title=False)
    frontier.plot(load_rows(b4_run), set(b4.NEW_TASKS), paths[2], title=False)
    return paths


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sweep", required=True, type=Path, help="the main scripted sweep")
    ap.add_argument("--b4-run", required=True, type=Path, help="the B4 sweep")
    ap.add_argument("--out", default=Path("paper/figs"), type=Path)
    a = ap.parse_args(argv)
    for p in export(a.sweep, a.b4_run, a.out):
        print(f"wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
