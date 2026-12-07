"""trajauth: a sandbox and harness for trajectory-aware, risk-budgeted
authorization of tool-using LLM agents.

Package map
-----------
records      Shared data types (tool calls, decisions, step records).
sandbox/     The synthetic world, its tools, provenance tracking and harm checks.
authorizers/ The decision layer every tool call passes through.
agents/      Who proposes tool calls: a scripted driver or an LLM.
llm/         A dependency-free client for OpenAI-compatible chat APIs.
tasks        Loading task files from tasks/.
runner       Runs one session: agent -> authorizer -> tool -> log.
trajlog      JSONL logging of every action and every session.
cli          Command-line entry point (python -m trajauth ...).
"""

__version__ = "0.1.0"
