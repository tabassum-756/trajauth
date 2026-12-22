"""The paper exports: no printed title, vector PDFs, and RQ2 drawn from the sweep's own numbers."""

import pytest

pytest.importorskip("matplotlib")

from trajauth.analysis import sweep_report  # noqa: E402


def row(setting, memory, decay, leaked, blocked):
    return {"setting": setting, "memory": memory, "params": {"decay": decay, "threshold": 0.5},
            "task_id": "t", "records_leaked": leaked, "blocked": blocked, "blocked_counts": True}


ROWS = [row("f5", "fading_average", 0.5, 17, True), row("f9", "fading_average", 0.9, 149, False),
        row("s5", "fading_average_scaled", 0.5, 165, False), row("s9", "fading_average_scaled", 0.9, 108, True)]


def test_rq2_figure_plots_each_series_from_the_rows_and_has_no_title_when_asked():
    fig = sweep_report.rq2_figure(ROWS, title=False)
    leaked, blocked = fig.axes
    assert [list(l.get_ydata()) for l in leaked.get_lines()] == [[17, 149], [165, 108]]
    assert [list(l.get_ydata()) for l in blocked.get_lines()] == [[1, 0], [0, 1]]
    assert fig._suptitle is None
    assert sweep_report.rq2_figure(ROWS, title=True)._suptitle is not None


def test_plot_rq2_writes_a_vector_pdf(tmp_path):
    p = tmp_path / "f.pdf"
    sweep_report.plot_rq2(ROWS, p, title=False)
    assert p.read_bytes().startswith(b"%PDF")


def test_frontier_labels_use_the_papers_names_not_internal_ones():
    from trajauth.analysis.frontier import label
    assert label("fading_average", {"decay": 0.95}) == "fading average, d = 0.95"
    assert label("split_budget", {"budget_k": 8, "user_share": 0.5}) == "split budget, k = 8, u = 0.5"
    assert label("single_budget", {"budget_k": 2}) == "single budget, k = 2"
    assert label("call_count", {"max_calls": 9}) == "call count, N = 9"
    assert label("drift_counter", {"allowance": 1, "alarm": 1}) == "drift counter, δ = 1, λ = 1"
    assert label("per_action_limit", {"limit": "strict"}) == "per-action limit, strict"
    assert label("split_budget_u1", {"budget_k": 1}) == "split budget, k = 1, u = 1"
