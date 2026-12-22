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
