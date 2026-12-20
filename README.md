# plan-privilege-check

Check that an inspectable agent plan stays inside the privileges it was
granted — before a human approves it.

An agent should never quietly grow its own powers. This small,
standard-library-only checker verifies **privilege confinement** for a
plan written as JSON:

- **Ungranted privileges** — a step requests a power the plan was
  never granted.
- **Scope widening** — a grant for `files.read` under `reports/` does
  not cover reading `/etc/passwd`.
- **Expired grants** — a grant that lapsed before the check cannot
  authorise a step.
- **Delegation escalation** — a child step must hold a subset of its
  parent step's privileges; delegation only shrinks power
  (monotonic confinement).
- **Ungated sensitive privileges** — `write` / `delete` / `send` /
  `admin` / `execute` / `pay` privileges need a human gate
  (`"gated": true`) on the step that uses them.
- **Unused grants** — flagged as warnings, so least-privilege stays
  honest.

## Usage

```bash
python3 plan_privilege_check.py examples/confined-plan.json
python3 plan_privilege_check.py examples/escalating-plan.json
python3 plan_privilege_check.py plan.json --now 2026-12-20T09:00:00Z
```

Exit code `0` = `CONFINED`, `1` = `ESCALATION` (blockers found),
`2` = bad input. The report is JSON: verdict, blocker/warning counts,
unused grants, and one finding per problem naming the step.

## Plan format

```json
{
  "id": "weekly-report",
  "granted_privileges": [
    {"name": "files.read", "scope": "reports/"},
    {"name": "mail.send", "scope": "team@example.com",
     "expires_at": "2026-12-31T00:00:00Z"}
  ],
  "steps": [
    {"id": "read",
     "privileges": [{"name": "files.read", "scope": "reports/q4.csv"}]},
    {"id": "send", "gated": true,
     "privileges": [{"name": "mail.send", "scope": "team@example.com"}]}
  ]
}
```

A privilege may be a bare string (`"files.read"`, no scope). A granted
scope of `"*"` covers any requested scope; otherwise the requested
scope must equal the granted scope or sit under it as a path. A step
may name its parent with `"parent_step"` to enable the delegation
check.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Part of a series of small tools for trustworthy, explainable,
human-in-the-loop agentic AI: inspectable plans, human approval, and
sandboxed, logged execution.
