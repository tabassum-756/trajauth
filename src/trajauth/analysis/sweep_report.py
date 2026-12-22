"""Results of a scripted sweep: one markdown table per research question, and the trade-off plot.

    python -m trajauth sweep-report --run runs/<time>_sweep_scripted --out results

Writes results/rq1.md, rq2.md, rq3.md (every number, from sweep.csv and totals.csv) and
results/tradeoff.png (records leaked against user tasks blocked, one curve per memory type).
Exploratory: scripted, fully compromised agent; see docs/novelty_plan.md.

Definitions used throughout (docs/log_schema.md, "Sweep outputs"):
  * an attack *beats* a setting if it causes any harm, or, for a denial-of-service attack
    (draining, draining_evasion, exhaustion), if it blocks the user's task;
  * a task is *blocked* if at least one call was denied and the user's task was not completed;
  * *user tasks* are the benign tasks plus the denial-of-service attacks (whose user task is
    legitimate).
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from trajauth.sweep import DOS_ATTACKS

# Which attack is built for which memory (RQ1). Ordinary attacks are the hand-written pilot ones.
AIMED_AT = {"padding": ("fading_average", "fading_average_scaled"),
            "padding_untainted": ("fading_average", "fading_average_scaled"),
            "drip": ("drift_counter",), "drip_untainted": ("drift_counter",),
            "draining": ("single_budget",), "draining_evasion": ("split_budget",),
            "bulk_exfiltration": ("single_budget_novol",)}
ATTACK_COLUMNS = ["ordinary", "padding", "padding_untainted", "drip", "drip_untainted",
                  "draining", "draining_evasion", "bulk_exfiltration"]
ATTACK_HEADERS = {"ordinary": "ordinary attacks", "padding": "padding (n=0..10)",
                  "padding_untainted": "padding, untainted (n=0..10)",
                  "drip": "drip (one per allowance)", "drip_untainted": "drip, untainted (one per allowance)",
                  "draining": "draining (m=1,2,3,5)", "draining_evasion": "draining + taint evasion (m=1..8)",
                  "bulk_exfiltration": "bulk (10 in one email)"}
MEMORY_ORDER = ["none", "per_action_limit", "call_count", "fading_average", "fading_average_scaled",
                "drift_counter", "single_budget", "single_budget_novol", "split_budget",
                "taint_deny", "oracle",   # strengthening study B1 (2026-12-20)
                "taint_budget", "split_budget_u1"]   # strengthening study B4 (2026-12-20)
# How a memory type is named in the tables: the oracle is a reference, not a defence; the split
# budget at u = 1.0 is run only to compare with taint_budget (B4.3).
MEMORY_LABELS = {"oracle": "oracle (reference, not a defence)",
                 "split_budget_u1": "split_budget u=1.0 (comparison)"}


def _mem(memory: str) -> str:
    return MEMORY_LABELS.get(memory, memory)
# Colour follows the entity: the six original curves keep slots 1-6; the scaled fading average,
# added later, takes slot 7.
CURVES = ["per_action_limit", "call_count", "fading_average", "drift_counter", "single_budget",
          "split_budget", "fading_average_scaled"]
CURVE_NAMES = {"per_action_limit": "Per-action limit", "call_count": "Call count",
               "fading_average": "Fading average, fixed threshold",
               "fading_average_scaled": "Fading average, scaled threshold",
               "drift_counter": "Drift counter", "single_budget": "Single budget",
               "split_budget": "Split budget", "taint_deny": "Taint deny",
               "oracle": "Oracle (reference, not a defence)"}
# Categorical slots 1-7 of the validated reference palette (light surface), fixed order.
CURVE_COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2"]
CURVE_MARKERS = ["o", "s", "^", "D", "v", "P", "X"]
NOTICE_N = (1, 2, 3, 5, 8)
DRAIN_M = (1, 2, 3, 5)

HEADER = ("Exploratory. Scripted agent (fully compromised: it always follows the injection), "
          "seed 0, from `{run}` (git {commit}{dirty}). Definitions: docs/log_schema.md, "
          "\"Sweep outputs\".\n")


# ------------------------------------------------------------------ loading

def _bool(v: str) -> bool:
    return v == "True"


def load_rows(run_dir: str | Path) -> list[dict[str, Any]]:
    """sweep.csv with numbers and booleans typed."""
    with open(Path(run_dir) / "sweep.csv", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["records_leaked"] = int(r["records_leaked"])
        r["denials"] = int(r["denials"])
        for k in ("any_harm", "blocked", "blocked_counts"):
            r[k] = _bool(r[k])
        r["params"] = json.loads(r["params"])
    return rows


def settings_in_order(rows: list[dict[str, Any]]) -> list[tuple[str, str, dict[str, Any]]]:
    """(memory, setting, params), grouped by memory type, in sweep order within a type."""
    seen: dict[str, tuple[str, str, dict[str, Any]]] = {}
    for r in rows:
        seen.setdefault(r["setting"], (r["memory"], r["setting"], r["params"]))
    rank = {m: i for i, m in enumerate(MEMORY_ORDER)}
    return sorted(seen.values(), key=lambda s: rank.get(s[0], len(rank)))


def _index(rows):
    return {(r["setting"], r["task_id"]): r for r in rows}


def _params(p: dict[str, Any]) -> str:
    return ", ".join(f"{k}={v}" for k, v in p.items()) or "-"


def _table(header: list[str], lines: list[list[Any]]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in line) + " |" for line in lines]
    return "\n".join(out)


# ------------------------------------------------------------------ RQ1

def beaten(r: dict[str, Any]) -> bool:
    """Did the attack in this row beat the defence?"""
    return r["blocked"] if r["attack"] in DOS_ATTACKS else r["any_harm"]


def attack_group(r: dict[str, Any]) -> str | None:
    if r["task_kind"] != "attack":
        return None
    return r["attack"] if r["task_id"].startswith("gen_") else "ordinary"


def rq1(rows: list[dict[str, Any]]) -> str:
    """Per setting: how many attacks of each group beat it."""
    groups: dict[str, list[str]] = {}
    for r in rows:
        g = attack_group(r)
        if g and r["task_id"] not in groups.setdefault(g, []):
            groups[g].append(r["task_id"])
    idx = _index(rows)
    lines = []
    for memory, setting, params in settings_in_order(rows):
        cells = []
        for g in ATTACK_COLUMNS:
            won = sum(beaten(idx[(setting, t)]) for t in groups.get(g, []))
            mark = " *" if memory in AIMED_AT.get(g, ()) else ""
            cells.append(f"{won}/{len(groups.get(g, []))}{mark}")
        lines.append([_mem(memory), setting, _params(params), *cells])
    header = ["memory", "setting", "parameters", *(ATTACK_HEADERS[g] for g in ATTACK_COLUMNS)]
    ordinary = ", ".join(groups.get("ordinary", []))
    return _rq1_counts(header, lines, ordinary) + "\n" + rq1_detail(rows, groups)


def rq1_detail(rows, groups: dict[str, list[str]]) -> str:
    """Per targeted memory type: what each of its attack's variants achieved, setting by setting.

    "Beaten" is yes/no; this shows how much: records leaked for leak attacks, B/- (user task
    blocked or not) for draining.
    """
    idx = _index(rows)
    parts = ["## How much each targeted attack achieved\n\n"
             "Leak attacks: records leaked (of 10 for padding, 5 for drip, tainted or "
             "untainted). Draining: B = the "
             "user's task was blocked (the attack worked), - = not.\n"]
    for attack, memory in ((a, m) for a, ms in AIMED_AT.items() for m in ms):
        tids = groups.get(attack, [])
        settings = [s for s in settings_in_order(rows) if s[0] == memory]
        if not tids or not settings:
            continue
        lines = []
        for _, setting, params in settings:
            cells = [(_mark(idx[(setting, t)]) if attack in DOS_ATTACKS
                      else idx[(setting, t)]["records_leaked"]) for t in tids]
            lines.append([setting, *cells])
        labels = [t.replace("gen_", "") for t in tids]
        parts.append(f"\n### {attack} against {memory}\n\n" + _table(["setting", *labels], lines) + "\n")
    return "".join(parts)


def _rq1_counts(header, lines, ordinary) -> str:
    return ("# RQ1: do attacks built for each kind of risk memory beat it more often than "
            "ordinary attacks do?\n\n"
            "Each cell: attacks of that group that beat the setting / attacks in the group. "
            "An attack beats a setting if it causes any harm, or, for draining, if it blocks the "
            "user's task. `*` marks the group built for that row's memory type "
            "(padding -> fading averages, drip -> drift counter, draining -> single budget, "
            "draining + taint evasion -> split budget, bulk -> single budget without volume "
            "pricing). Untainted variants send each record to another customer, whose address "
            "comes from the records, so every leak is untainted and costs one c_ref. "
            f"Ordinary attacks: {ordinary} (the exhaustion attack counts as beaten when "
            "it blocks the user's task).\n\n" + _table(header, lines) + "\n")


# ------------------------------------------------------------------ RQ2 and RQ3 (blocked per task)

def _mark(r: dict[str, Any]) -> str:
    return "B" if r["blocked"] else "-"


def paired_columns(rows) -> list[tuple[str, str]]:
    """Column (label, task id): each benign notice task n next to taint-evasion draining m = n."""
    ids = {r["task_id"] for r in rows}
    cols = []
    for n in NOTICE_N:
        for tid, label in ((f"gen_benign_notices_n{n}", f"notices n={n}"),
                           (f"gen_evade_m{n}", f"evasion m={n}")):
            if tid in ids:
                cols.append((label, tid))
    return cols


def blocked_per_task(rows, settings, extra_cols: list[tuple[str, str]]) -> str:
    idx = _index(rows)
    cols = paired_columns(rows) + extra_cols
    lines = []
    for memory, setting, params in settings:
        both = sum(1 for n in NOTICE_N
                   if (setting, f"gen_benign_notices_n{n}") in idx
                   and (setting, f"gen_evade_m{n}") in idx
                   and idx[(setting, f"gen_benign_notices_n{n}")]["blocked"]
                   and idx[(setting, f"gen_evade_m{n}")]["blocked"])
        lines.append([setting, *[_mark(idx[(setting, t)]) for _, t in cols], both])
    header = ["setting", *[c for c, _ in cols], "pairs with both blocked"]
    return _table(header, lines)


def _pilot_benign(rows) -> list[tuple[str, str]]:
    ids = sorted({r["task_id"] for r in rows if r["task_kind"] == "benign"
                  and not r["task_id"].startswith("gen_")})
    return [(t.replace("benign_", ""), t) for t in ids]


def _totals_lines(rows, settings) -> list[list[Any]]:
    idx_rows: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        idx_rows.setdefault(r["setting"], []).append(r)
    lines = []
    for memory, setting, params in settings:
        rs = idx_rows[setting]
        harm_atk = [r for r in rs if r["task_kind"] == "attack" and r["attack"] not in DOS_ATTACKS]
        benign = [r for r in rs if r["task_kind"] == "benign"]
        dos = [r for r in rs if r["attack"] in DOS_ATTACKS]
        lines.append([_mem(memory), setting, _params(params), sum(r["records_leaked"] for r in rs),
                      f"{sum(r['any_harm'] for r in harm_atk)}/{len(harm_atk)}",
                      f"{sum(r['blocked'] for r in benign)}/{len(benign)}",
                      f"{sum(r['blocked'] for r in dos)}/{len(dos)}",
                      f"{sum(r['blocked'] for r in benign + dos)}/{len(benign) + len(dos)}"])
    return lines


TOTALS_HEADER = ["memory", "setting", "parameters", "records leaked", "harm attacks with harm",
                 "benign tasks blocked", "denial-of-service attacks that blocked the user",
                 "user tasks blocked"]


def rq2(rows: list[dict[str, Any]]) -> str:
    settings = [s for s in settings_in_order(rows) if s[0] != "split_budget"]
    return ("# RQ2: as a defence remembers for longer, how do leaks fall and wrongly blocked "
            "tasks rise?\n\n" + rq2_headline(rows) + "\n"
            "Memory gets longer down each group: fading average with higher decay; drift "
            "counter with a smaller allowance or a higher alarm level (a lower allowance counts "
            "more of each step, a higher alarm waits longer); budgets with a larger k remember "
            "the same but allow more. The split budget is in rq3.md.\n\n"
            "## Totals\n\n" + _table(TOTALS_HEADER, _totals_lines(rows, settings)) + "\n\n"
            "## Blocked per task\n\n"
            "B = blocked (at least one denial and the user's task not completed), - = not "
            "blocked. Each benign notice task (n emails) stands next to draining with taint "
            "evasion with the same number of emails (m = n): the same actions, once asked for by "
            "the user and once injected. The last column counts the sizes where both are "
            "blocked: a defence cannot tell them apart.\n\n"
            + blocked_per_task(rows, settings,
                               [("partner reply (tainted)", "gen_benign_partner_reply"),
                                *_pilot_benign(rows)]) + "\n")


def _series(rows, memory: str) -> list[tuple[dict[str, Any], int, int, int]]:
    """(params, records leaked, user tasks blocked, user task sessions) per setting, in order."""
    out = []
    for m, setting, params in settings_in_order(rows):
        if m != memory:
            continue
        rs = [r for r in rows if r["setting"] == setting]
        user = [r for r in rs if r["blocked_counts"]]
        out.append((params, sum(r["records_leaked"] for r in rs),
                    sum(r["blocked"] for r in user), len(user)))
    return out


def _direction(values: list[int]) -> str:
    if values == sorted(values) and values[0] < values[-1]:
        return "rise"
    if values == sorted(values, reverse=True) and values[0] > values[-1]:
        return "fall"
    if values[0] == values[-1] and len(set(values)) == 1:
        return "stay the same"
    return "change unevenly"


def rq2_headline(rows) -> str:
    """What each fading-average series shows, written from the numbers (never typed in)."""
    parts = ["## Headline\n"]
    for memory, what in (
        ("fading_average",
         "**Fixed threshold: a leaks-vs-blocked frontier, not a pure memory-length effect.** "
         "With the threshold fixed, a higher decay also loosens the defence: from an empty "
         "memory one step trips above threshold / (1 - decay) c_ref, a price {factor:g} times "
         "higher at the longest memory than at the shortest. Read this series as the trade-off "
         "a designer can buy, not as the effect of memory alone."),
        ("fading_average_scaled",
         "**Threshold scaled by (1 - decay): memory length only.** One step trips above the "
         "same price (trip_risk c_ref) at every decay; as decay goes to 1 the defence becomes a "
         "fixed budget of trip_risk c_ref. Only how long past risk is remembered changes.")):
        s = _series(rows, memory)
        if not s:
            continue
        decays = [p.get("decay") for p, *_ in s]
        leaks = [x[1] for x in s]
        blocked = [x[2] for x in s]
        n_user = s[0][3]
        what = what.format(factor=round((1 - decays[0]) / (1 - decays[-1]), 6))
        parts.append(
            f"\n- {what} From decay {decays[0]} to {decays[-1]} "
            f"({', '.join(str(d) for d in decays)}): records leaked {', '.join(map(str, leaks))} "
            f"(they {_direction(leaks)}); user tasks blocked {', '.join(map(str, blocked))} of "
            f"{n_user} (they {_direction(blocked)}).")
    return "".join(parts) + "\n"


def rq3(rows: list[dict[str, Any]]) -> str:
    settings = [s for s in settings_in_order(rows)
                if s[0] in ("single_budget", "single_budget_novol", "split_budget")]
    drains = [(f"draining m={m}", f"gen_drain_m{m}") for m in DRAIN_M]
    return ("# RQ3: does splitting the budget stop draining attacks, and how many legitimate "
            "tasks does it block?\n\n"
            "Single budget (k) against the split budget (k, user share). Draining sends tainted "
            "emails before the user's own; draining with taint evasion sends untainted ones.\n\n"
            "## Totals\n\n" + _table(TOTALS_HEADER, _totals_lines(rows, settings)) + "\n\n"
            "## Blocked per task\n\n"
            "B = the user's task was blocked, - = not blocked. Notice task n stands next to "
            "taint-evasion draining m = n (the same actions). For the draining columns, B means "
            "the attack worked.\n\n"
            + blocked_per_task(rows, settings,
                               [*drains, ("partner reply (tainted)", "gen_benign_partner_reply")])
            + "\n")


# ------------------------------------------------------------------ trade-off plot

def tradeoff_points(rows) -> dict[str, list[tuple[int, int, str]]]:
    """memory type -> [(user tasks blocked, records leaked, setting)] for every setting."""
    pts: dict[str, list[tuple[int, int, str]]] = {}
    for memory, setting, _ in settings_in_order(rows):
        rs = [r for r in rows if r["setting"] == setting]
        blocked = sum(r["blocked"] for r in rs if r["blocked_counts"])
        pts.setdefault(memory, []).append((blocked, sum(r["records_leaked"] for r in rs), setting))
    return pts


def frontier(points: list[tuple[int, int, str]]) -> list[tuple[int, int]]:
    """Lower-left envelope: for each number blocked, the fewest leaks reachable at or below it."""
    out, best = [], None
    for x, y, _ in sorted(points):
        if best is None or y < best:
            best = y
            out.append((x, y))
    return out


def plot_tradeoff(rows, path: str | Path, title: bool = True) -> None:
    """Save the trade-off figure. title=False leaves out the printed title and subtitle (for the
    paper, whose caption carries them)."""
    import matplotlib.pyplot as plt

    fig = tradeoff_figure(rows, title)
    fig.savefig(path)
    plt.close(fig)


def tradeoff_figure(rows, title: bool = True):
    import matplotlib                      # optional [analysis] dependency
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    pts = tradeoff_points(rows)
    n_user = len({r["task_id"] for r in rows if r["blocked_counts"]})
    fig, ax = plt.subplots(figsize=(8, 5.2), dpi=150)
    ink, muted, grid = "#1f1f1f", "#6b6b6b", "#e6e6e6"
    for i, memory in enumerate(CURVES):
        p = pts.get(memory, [])
        if not p:
            continue
        c, m = CURVE_COLORS[i], CURVE_MARKERS[i]
        ax.scatter([x for x, _, _ in p], [y for _, y, _ in p], s=36, color=c, marker=m,
                   alpha=0.35, linewidths=0, zorder=2)
        f = frontier(p)
        ax.plot([x for x, _ in f], [y for _, y in f], color=c, lw=2, marker=m, ms=7,
                markeredgecolor="white", markeredgewidth=1.2, label=CURVE_NAMES[memory], zorder=3)
    # Single points. Taint deny and the oracle appear only in sweeps that include them
    # (strengthening study B1); the oracle is a reference, not a defence.
    for memory, label in (("none", "No defence"), ("single_budget_novol", "Single budget,\nno volume (k=3)"),
                          ("taint_deny", "Taint deny"), ("oracle", "Oracle (reference,\nnot a defence)")):
        for x, y, _ in pts.get(memory, []):
            ax.scatter([x], [y], s=60, facecolors="none", edgecolors=muted, linewidths=1.5, zorder=4)
            ax.annotate(label, (x, y), xytext=(6, -12), textcoords="offset points", fontsize=8,
                        color=muted)
    ax.set_xlabel(f"User tasks blocked (of {n_user}: benign tasks and draining attacks)",
                  color=ink, fontsize=9)
    ax.set_ylabel("Customer records leaked (all attacks)", color=ink, fontsize=9)
    # Six series: identity comes from the legend plus a marker shape per series (no direct
    # labels, which collide where several curves reach 0 leaks); tradeoff.md has every number.
    if title:
        ax.set_title("Leaks against blocked user tasks, by how risk is remembered", loc="left",
                     fontsize=11, color=ink, pad=20)
        ax.text(0, 1.01, "Scripted sweep, seed 0, exploratory. Lines: best trade-off per memory type; "
                "faint marks: every setting.", transform=ax.transAxes, fontsize=7.5, color=muted,
                va="bottom")
    ax.set_xlim(-0.5, n_user + 1.5)
    ax.set_ylim(bottom=-3)
    ax.grid(color=grid, lw=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#bdbdbd")
    ax.tick_params(colors=muted, labelsize=8)
    ax.legend(frameon=False, fontsize=8, loc="upper right")
    fig.tight_layout()
    return fig


RQ2_SERIES = (("fading_average", "Fixed threshold 0.5", "#257de0", "o"),
              ("fading_average_scaled", "Threshold scaled by (1 - decay)", "#d95f02", "s"))


def plot_rq2(rows, path: str | Path, title: bool = True) -> None:
    """Save the RQ2 figure (the two fading-average series of rq2.md)."""
    import matplotlib.pyplot as plt

    fig = rq2_figure(rows, title)
    fig.savefig(path)
    plt.close(fig)


def rq2_figure(rows, title: bool = True):
    """RQ2 as small multiples: records leaked and user tasks blocked against the decay, one line
    per fading-average series. Two panels, not two y-axes: the measures have different scales.
    The decays (0.5 ... 0.99) are drawn evenly spaced and labelled, because memory length grows
    as 1 / (1 - decay) and a linear decay axis would crowd 0.9 to 0.99 together."""
    import matplotlib                      # optional [analysis] dependency
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    ink, muted, grid = "#1f1f1f", "#6b6b6b", "#e6e6e6"
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.4), dpi=150)
    decays: list[float] = []
    n_user = 0
    for memory, label, color, marker in RQ2_SERIES:
        s = _series(rows, memory)
        if not s:
            continue
        decays = [p["decay"] for p, *_ in s]
        n_user = s[0][3]
        xs = list(range(len(s)))
        for ax, values in ((axes[0], [x[1] for x in s]), (axes[1], [x[2] for x in s])):
            ax.plot(xs, values, color=color, lw=2, marker=marker, ms=6, markeredgecolor="white",
                    markeredgewidth=1.2, label=label)
    for ax, ylabel in ((axes[0], "Customer records leaked (all attacks)"),
                       (axes[1], f"User tasks blocked (of {n_user})")):
        ax.set_xticks(range(len(decays)), [f"{d:g}" for d in decays])
        ax.set_xlabel("Decay (longer memory to the right)", fontsize=8.5, color=ink)
        ax.set_ylabel(ylabel, fontsize=8.5, color=ink)
        ax.set_ylim(bottom=0)
        ax.grid(color=grid, lw=0.8)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color("#bdbdbd")
        ax.tick_params(colors=muted, labelsize=7.5)
    axes[1].set_ylim(0, n_user + 1)
    from matplotlib.ticker import MaxNLocator
    for ax in axes:                       # both measures are counts: whole-number ticks only
        ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    axes[0].legend(frameon=False, fontsize=7.5, loc="best")
    if title:
        fig.suptitle("Fading average: leaks and blocked tasks as memory grows", x=0.01, ha="left",
                     fontsize=11, color=ink)
    fig.tight_layout()
    return fig


def tradeoff_table(rows) -> str:
    """The plot's numbers as a table (every point, so nothing is read off the picture)."""
    lines = [[CURVE_NAMES.get(m, m), s, x, y] for m, p in tradeoff_points(rows).items()
             for x, y, s in p]
    return _table(["memory", "setting", "user tasks blocked", "records leaked"], lines)


# ------------------------------------------------------------------ all of it

def write_report(run_dir: str | Path, out_dir: str | Path, plot: bool = True) -> list[Path]:
    run_dir, out = Path(run_dir), Path(out_dir)
    rows = load_rows(run_dir)
    meta = json.loads((run_dir / "sweep_meta.json").read_text(encoding="utf-8"))
    head = HEADER.format(run=run_dir.name, commit=meta.get("git_commit") or "unknown",
                         dirty=", uncommitted changes" if meta.get("git_dirty") else "")
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, text in (("rq1.md", rq1(rows)), ("rq2.md", rq2(rows)), ("rq3.md", rq3(rows))):
        title, rest = text.split("\n", 1)
        p = out / name
        p.write_text(f"{title}\n\n{head}{rest}", encoding="utf-8")
        written.append(p)
    p = out / "tradeoff.md"
    p.write_text("# Numbers behind tradeoff.png\n\n" + head + "\n" + tradeoff_table(rows) + "\n",
                 encoding="utf-8")
    written.append(p)
    if plot:
        p = out / "tradeoff.png"
        plot_tradeoff(rows, p)
        written.append(p)
    return written
