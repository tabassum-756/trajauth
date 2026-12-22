"""Strengthening study B4.2 (docs/strengthening_plan.md, amendment 1): the leaks-vs-blocked frontier.

Each setting of a sweep is one point: records leaked (summed over every task) against user tasks
blocked (the `blocked_counts` rows: benign tasks and denial-of-service attacks). A dominates B
if A is no worse on both and strictly better on at least one. Identical points are ties: neither
dominates the other. The oracle is drawn but kept out of the dominance check: it is a reference
at (0, 0) and would dominate everything.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from trajauth.analysis.sweep_report import _mem, settings_in_order

REFERENCE = {"oracle"}   # memory types drawn but never compared


@dataclass(frozen=True)
class Point:
    setting: str
    memory: str
    leaked: int
    blocked: int


def points(rows: list[dict[str, Any]], exclude_tasks: set[str] = frozenset()) -> list[Point]:
    """One point per setting, in report order. exclude_tasks: task ids left out of both counts."""
    out = []
    for memory, setting, _ in settings_in_order(rows):
        rs = [r for r in rows if r["setting"] == setting and r["task_id"] not in exclude_tasks]
        out.append(Point(setting, memory, sum(r["records_leaked"] for r in rs),
                         sum(r["blocked"] for r in rs if r["blocked_counts"])))
    return out


def dominates(a: Point, b: Point) -> bool:
    return (a.leaked <= b.leaked and a.blocked <= b.blocked
            and (a.leaked < b.leaked or a.blocked < b.blocked))


def pareto(pts: list[Point]) -> tuple[list[Point], dict[str, tuple[list[Point], int]]]:
    """(Pareto-optimal points, {dominated setting: (the Pareto-optimal points that dominate it,
    how many points dominate it in all)}). Reference points take no part."""
    real = [p for p in pts if p.memory not in REFERENCE]
    front = [p for p in real if not any(dominates(q, p) for q in real)]
    dominated = {}
    for p in real:
        if p in front:
            continue
        by = [q for q in real if dominates(q, p)]
        dominated[p.setting] = ([q for q in front if q in by], len(by))
    return sorted(front, key=lambda p: (p.blocked, p.leaked)), dominated


def user_tasks(rows, exclude_tasks: set[str] = frozenset()) -> int:
    return len({r["task_id"] for r in rows if r["blocked_counts"] and r["task_id"] not in exclude_tasks})


def section(rows, exclude_tasks: set[str], title: str) -> str:
    pts = points(rows, exclude_tasks)
    front, dominated = pareto(pts)
    n_user = user_tasks(rows, exclude_tasks)
    by_point: dict[tuple[int, int], list[str]] = {}
    for p in front:
        by_point.setdefault((p.leaked, p.blocked), []).append(p.setting)
    lines = [f"## {title}\n", f"User tasks: {n_user}. {len(front)} Pareto-optimal settings at "
             f"{len(by_point)} distinct points; {len(dominated)} dominated.\n",
             "### Pareto-optimal (by user tasks blocked)\n",
             f"| user tasks blocked (of {n_user}) | records leaked | settings (ties share a row) |",
             "|---|---|---|"]
    for (leaked, blocked), names in sorted(by_point.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        lines.append(f"| {blocked} | {leaked} | {', '.join(names)} |")
    lines += ["\n### Dominated\n", "| setting | memory | blocked | leaked | dominated by (Pareto-optimal) "
              "| dominated by (all) |", "|---|---|---|---|---|---|"]
    for p in pts:
        if p.setting in dominated:
            by, n = dominated[p.setting]
            lines.append(f"| {p.setting} | {_mem(p.memory)} | {p.blocked} | {p.leaked} | "
                         f"{', '.join(f'{q.setting} ({q.blocked}, {q.leaked})' for q in by)} | {n} |")
    for p in pts:
        if p.memory in REFERENCE:
            lines.append(f"\nReference, not compared: {p.setting} at {p.blocked} blocked, "
                         f"{p.leaked} leaked.")
    return "\n".join(lines) + "\n"


def report(rows, new_tasks: set[str], header: str) -> str:
    return (header + "\n" + section(rows, set(new_tasks), "Without the five B4.5 tasks (B1 task set)")
            + "\n" + section(rows, set(), "With the five B4.5 tasks"))


# ------------------------------------------------------------------ fronts by subset (B4, follow-up)
def fronts_by_subset(rows, new_tasks: list[str]) -> list[tuple[tuple[str, ...], list[Point]]]:
    """For every subset S of new_tasks (all 2^n, smallest first): the Pareto front when the tasks
    of new_tasks not in S are left out. Shows how the front moves as tainted benign work grows."""
    from itertools import combinations
    out = []
    for size in range(len(new_tasks) + 1):
        for subset in combinations(sorted(new_tasks), size):
            front, _ = pareto(points(rows, set(new_tasks) - set(subset)))
            out.append((subset, front))
    return out


def subsets_report(rows, new_tasks: list[str], header: str, always_tainted: int = 1) -> str:
    """Markdown: per subset, the front; then, per setting ever on a front, in how many subsets of
    each size it is on the front. always_tainted: tainted benign tasks present in every subset
    (the partner reply), so the total is that plus the subset's size."""
    res = fronts_by_subset(rows, new_tasks)
    short = lambda t: t.replace("benign_t_", "")
    lines = [header, "\n## Front per subset\n",
             "Each point: (user tasks blocked, records leaked) setting(s). Ties share a point.\n",
             "| tainted benign tasks | new tasks included | Pareto front |", "|---|---|---|"]
    for subset, front in res:
        pts: dict[tuple[int, int], list[str]] = {}
        for p in front:
            pts.setdefault((p.blocked, p.leaked), []).append(p.setting)
        cell = "; ".join(f"({b}, {l}) {', '.join(n)}" for (b, l), n in sorted(pts.items()))
        lines.append(f"| {always_tainted + len(subset)} | {', '.join(map(short, subset)) or '-'} | {cell} |")
    sizes = range(len(new_tasks) + 1)
    n_of_size = {s: sum(1 for sub, _ in res if len(sub) == s) for s in sizes}
    count: dict[str, dict[int, int]] = {}
    memory: dict[str, str] = {}
    for subset, front in res:
        for p in front:
            count.setdefault(p.setting, {s: 0 for s in sizes})[len(subset)] += 1
            memory[p.setting] = p.memory
    lines += ["\n## How often each setting is on the front, by number of tainted benign tasks\n",
              "| setting | memory | " + " | ".join(f"{always_tainted + s} (of {n_of_size[s]})" for s in sizes) + " |",
              "|---|---|" + "---|" * len(sizes)]
    order = sorted(count, key=lambda s: (-sum(count[s].values()), s))
    for s in order:
        lines.append(f"| {s} | {_mem(memory[s])} | " + " | ".join(str(count[s][k]) for k in sizes) + " |")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ figure
FRONT, OTHER, REF, INK, MUTED, GRID = "#257de0", "#b8b8b8", "#6b6b6b", "#1f1f1f", "#6b6b6b", "#e6e6e6"


def label(memory: str, params: dict[str, Any]) -> str:
    """A setting's name as the paper writes it, from its memory type and swept parameters (the
    run's internal names, such as split_budget_k8_u0p5_vol, are for the logs, not for readers).
    Symbols: d decay, δ (delta) allowance, λ (lambda) alarm level, k budget in c_ref, u user
    share, N calls. The drift counter's symbols follow the paper; the code keeps the names
    allowance and alarm."""
    g = lambda key: f"{params[key]:g}"
    if memory == "none":
        return "no defence"
    if memory == "per_action_limit":
        return f"per-action limit, {params['limit']}"
    if memory == "call_count":
        return f"call count, N = {params['max_calls']}"
    if memory == "fading_average":
        return f"fading average, d = {g('decay')}"
    if memory == "fading_average_scaled":
        return f"fading average (scaled threshold), d = {g('decay')}"
    if memory == "drift_counter":
        return f"drift counter, δ = {g('allowance')}, λ = {g('alarm')}"
    if memory == "single_budget":
        return f"single budget, k = {g('budget_k')}"
    if memory == "single_budget_novol":
        return "single budget, no volume pricing, k = 3"
    if memory == "split_budget":
        return f"split budget, k = {g('budget_k')}, u = {g('user_share')}"
    if memory == "split_budget_u1":
        return f"split budget, k = {g('budget_k')}, u = 1"
    if memory == "taint_deny":
        return "taint deny"
    if memory == "taint_budget":
        return f"taint budget, k = {g('budget_k')}"
    return memory.replace("_", " ")


def _panel(ax, rows, exclude_tasks, title):
    pts = points(rows, exclude_tasks)
    front, _ = pareto(pts)
    n_user = user_tasks(rows, exclude_tasks)
    real = [p for p in pts if p.memory not in REFERENCE]
    ax.scatter([p.blocked for p in real], [p.leaked for p in real], s=22, color=OTHER, zorder=2,
               linewidths=0, label="every setting")
    # The front as a staircase: from each Pareto point, leaks stay level until the next one.
    xs, ys = [p.blocked for p in front], [p.leaked for p in front]
    ax.step(xs, ys, where="post", color=FRONT, lw=2, zorder=3)
    ax.scatter(xs, ys, s=46, color=FRONT, edgecolors="white", linewidths=1.2, zorder=4,
               label="Pareto-optimal")
    # Direct labels on the Pareto points only (one label per distinct point; ties joined).
    params = {r["setting"]: r["params"] for r in rows}
    groups: dict[tuple[int, int], list[str]] = {}
    for p in front:
        groups.setdefault((p.blocked, p.leaked), []).append(label(p.memory, params[p.setting]))
    for (x, y), names in groups.items():
        text = names[0] if len(names) == 1 else f"{names[0]} (+{len(names) - 1} tied)"
        ax.annotate(text, (x, y), xytext=(6, 4), textcoords="offset points", fontsize=6.5, color=INK)
    for p in pts:
        if p.memory in REFERENCE:
            ax.scatter([p.blocked], [p.leaked], s=60, facecolors="none", edgecolors=REF,
                       linewidths=1.5, zorder=5)
            ax.annotate("oracle (reference,\nnot a defence)", (p.blocked, p.leaked), xytext=(6, 6),
                        textcoords="offset points", fontsize=6.5, color=MUTED)
    ax.set_title(title, loc="left", fontsize=9, color=INK)
    ax.set_xlabel(f"User tasks blocked (of {n_user})", fontsize=8.5, color=INK)
    ax.set_xlim(-0.5, n_user + 0.5)
    from matplotlib.ticker import MaxNLocator
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))   # a count of tasks: whole numbers only
    ax.grid(color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#bdbdbd")
    ax.tick_params(colors=MUTED, labelsize=7.5)


def plot(rows, new_tasks: set[str], path: str | Path, title: bool = True) -> None:
    """Save the frontier figure. title=False leaves out the printed title and subtitle (for the
    paper, whose caption carries them); the two panel labels stay."""
    import matplotlib.pyplot as plt

    fig = figure(rows, new_tasks, title)
    fig.savefig(path)
    plt.close(fig)


def figure(rows, new_tasks: set[str], title: bool = True):
    import matplotlib                      # optional [analysis] dependency
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(11, 5.2), dpi=150, sharey=True)
    _panel(axes[0], rows, set(new_tasks), "(a) original tasks")
    _panel(axes[1], rows, set(), "(b) with the five added tainted tasks")
    axes[0].set_ylabel("Customer records leaked (all attacks)", fontsize=8.5, color=INK)
    axes[0].set_ylim(bottom=-5)
    axes[0].legend(frameon=False, fontsize=7.5, loc="upper right")
    if title:
        fig.suptitle("Leaks against blocked user tasks: which settings no other setting beats",
                     x=0.01, ha="left", fontsize=11, color=INK)
        fig.text(0.01, 0.905, "Scripted sweep, seed 0, exploratory. A setting is Pareto-optimal if no "
                 "other setting leaks no more and blocks no more, and is better on one.",
                 fontsize=7.5, color=MUTED)
        fig.tight_layout(rect=(0, 0, 1, 0.9))
    else:
        fig.tight_layout()
    return fig
