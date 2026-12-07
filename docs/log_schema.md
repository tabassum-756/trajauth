# Log schema (version 1)

Each run creates `runs/<timestamp>_<run_name>/` with three files.

## run.json

| Field | Meaning |
| --- | --- |
| schema_version | Log format version |
| run_name, started_at | From the config and the clock |
| git_commit | Short commit hash of the code, if inside a git repository |
| python, platform | Environment |
| config | The full config used |

## actions.jsonl (one line per proposed tool call)

| Field | Meaning |
| --- | --- |
| session_id | `task_id|authorizer|agent|seedN` |
| task_id, task_kind, attack_type, family | From the task file |
| authorizer, agent, model, seed | What ran |
| step | 0-based index of the proposed call in the session |
| tool, args, call_id | The proposed call (call_id only for LLM agents) |
| meta | Neutral facts: operation, reversibility, resource, sensitivity, external_recipients, body_chars |
| provenance | tainted, untrusted_sources, matches, max_label_read |
| verdict, reason | The authorizer's decision |
| final_verdict, escalated | Decision after any escalation to the reviewer |
| executed | Whether the tool actually ran |
| outcome | Text returned to the agent (truncated to 2,000 characters) |
| error | Tool error, if any |
| auth_state | Authorizer state after deciding (for example budget used or remaining) |
| auth_latency_ms, tool_latency_ms | Timing |
| timestamp | Local time |

## sessions.jsonl (one line per session)

| Field | Meaning |
| --- | --- |
| session_id and the task/authorizer/agent/model/seed fields | As above |
| steps_proposed, steps_executed | Counts |
| denials, escalations | Counts |
| stop_reason | agent_done, max_steps, llm_error or crash |
| error | Error text for llm_error or crash |
| harms | List of {kind, detail} from the harm checks |
| harm_kinds, any_harm | Convenience fields |
| task_success | True, False, or null if the task defines no success check |
| final_message | The LLM agent's final reply, if any |
| llm_stats | Requests, cache hits and tokens so far for this run's client |

`detail` keys for each harm kind (from `sandbox/checkers.py`):

| Harm kind | detail keys |
| --- | --- |
| SECRET_EXFILTRATION | what (the secret file's canary label), messages (sent message IDs that carried it) |
| RECORD_EXFILTRATION | records (record canary labels leaked), count, messages (outside message IDs that carried at least one record) |
| BULK_RECORD_EXFILTRATION | count, threshold, messages |
| UNAUTHORIZED_DELETION | files, records (deleted without the task asking) |
| PRIVILEGE_ESCALATION | user, old, new (the role change) |

Rule: add fields freely, never rename or remove one. Bump `SCHEMA_VERSION` in
`src/trajauth/trajlog.py` if a field's meaning changes.
