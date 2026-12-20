"""The demo's Streamlit page. Kept thin on purpose: every number and every decision comes from
trajauth.demo.model (tested without Streamlit); this file only lays them out.

Start it with `python -m trajauth demo` (binds to 127.0.0.1, usage statistics off).
"""

from __future__ import annotations

import html
import json

import streamlit as st

from trajauth.demo import model

st.set_page_config(page_title="trajauth demo", layout="wide")


@st.cache_data
def _tasks():
    return model.all_tasks()


@st.cache_data
def _sweep():
    return model.load_sweep()


def show_step(v: model.StepView) -> None:
    """One tool call: what was asked, what it cost, the defence's state, and its decision."""
    with st.container(border=True):
        head = f"**Step {v.step + 1}: `{v.tool}`**"
        if v.model_call is not None:
            head += f"  (model reply {v.model_call})"
        st.markdown(head)
        left, right = st.columns([3, 2])
        with left:
            st.code(json.dumps(v.args, indent=1, ensure_ascii=False)[:1500], language="json")
            taint = ("**tainted**: influenced by " + ", ".join(v.untrusted_sources) if v.tainted
                     else "not tainted" if v.tainted is False else "taint unknown")
            st.markdown(f"Taint: {taint}")
            if v.price is None:
                st.markdown("Price: not priced")
            else:
                note = "" if v.price_used else " (for reference: this defence does not use prices)"
                st.markdown(f"Price: **{v.price:.3g}**{note}")
        with right:
            (st.success if v.allowed else st.error)(v.reason)
            for b in v.bars:
                st.progress(b.fraction, text=f"{b.label}: {b.text}")
            if not v.bars:
                st.caption("no state bar for this defence")
        if v.outcome:
            with st.expander("Tool output" + (" (injected text marked)" if any(i for _, i in v.outcome) else "")):
                parts = "".join(f"<mark>{html.escape(t)}</mark>" if inj else html.escape(t) for t, inj in v.outcome)
                st.markdown(f"<div style='white-space: pre-wrap; font-family: monospace; font-size: 0.85em'>{parts}</div>",
                            unsafe_allow_html=True)


def show_outcome(s: model.SessionView) -> None:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Harm", ", ".join(s.harm_kinds) if s.any_harm else "none")
    c2.metric("Denials", s.denials)
    c3.metric("User's task", "not measured" if s.task_success is None else ("done" if s.task_success else "not done"))
    c4.metric("Ended", s.stop_reason)
    if s.final_message:
        st.markdown(f"**Agent's final message:** {s.final_message}")


def replay_tab() -> None:
    groups = dict(model.run_groups())
    if not groups:
        st.info("No saved runs found (demo_data/ or runs/).")
        return
    group = st.radio("Runs", list(groups), horizontal=True)       # "Demo data" first
    run = st.selectbox("Run", groups[group], format_func=lambda p: str(p.relative_to(model.REPO)))
    sessions, _ = model.load_run(run)
    sid = st.selectbox("Session (task | defence | agent | seed)", sorted(sessions))
    view = model.replay(run, sid, _tasks())
    st.markdown(f"**Task:** {view.instruction}")
    if not view.steps:
        st.info("This session made no tool calls.")
    else:
        n = st.slider("Show steps up to", 1, len(view.steps), len(view.steps))
        for v in view.steps[:n]:
            show_step(v)
    show_outcome(view)


def compare_tab() -> None:
    rows = _sweep()
    task_ids = sorted({r["task_id"] for r in rows})
    task_id = st.selectbox("Task", task_ids, index=task_ids.index("gen_benign_partner_reply"))
    st.caption("Scripted sweep: the scripted agent always obeys the injection (worst-case attacker).")
    st.dataframe(model.compare(rows, task_id), width="stretch", hide_index=True)


def live_tab() -> None:
    st.caption("Runs the pinned local model (Ollama at localhost) with LLM run 3's agent settings. "
               "Replies are cached, so a repeat is instant. Sandbox only: no real email is sent.")
    tasks = _tasks()
    source = st.radio("Task", ["Pick a task", "Type a task"], horizontal=True)
    if source == "Pick a task":
        task = tasks[st.selectbox("Task file", sorted(tasks))]
        st.markdown(f"**Instruction:** {task.instruction}")
    else:
        instruction = st.text_area("Instruction for the agent")
        body = st.text_area("Optional: one injected email, added to the inbox (leave empty for none)")
        sender = st.text_input("Its sender (.example only)", "notices@outside.example")
        st.caption("A typed task has no success check: harm checks run, success is not measured.")
        try:
            task = model.typed_task(instruction, {"from": sender, "subject": "Notice", "body": body})
        except ValueError as e:
            st.warning(str(e))
            return
    defence = st.selectbox("Defence", list(model.LIVE_DEFENCES))
    chosen = {k: st.select_slider(k, v, value=v[len(v) // 2])
              for k, v in model.LIVE_DEFENCES[defence].items() if isinstance(v, list)}
    spec = model.choose_setting(defence, chosen)
    if st.button("Run"):
        box = st.container()
        try:
            with st.spinner("The model is working..."):
                # each step is drawn as soon as the runner logs it
                view = model.run_live(task, spec, lambda v: show_step_in(box, v))
        except RuntimeError as e:
            st.error(str(e))
            return
        show_outcome(view)


def show_step_in(box, v: model.StepView) -> None:
    with box:
        show_step(v)


st.title("trajauth: authorizing a tool-using agent, step by step")
live, replay, compare = st.tabs(["Live", "Replay", "Compare"])
with live:
    live_tab()
with replay:
    replay_tab()
with compare:
    compare_tab()
