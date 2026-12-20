#!/usr/bin/env python3
"""Check an inspectable plan stays inside its granted privileges.

An agent plan should never quietly grow its own powers. Before a human
approves a plan, this checker verifies privilege confinement:

* every privilege a step requests was actually granted to the plan
  (no ungranted / invented privileges),
* a step's scope stays inside the granted scope (a grant for
  ``files:reports/`` does not cover ``files:/etc``),
* grants have not expired by the time of the check,
* delegation only shrinks power: a child step's privileges must be a
  subset of its parent step's (monotonic confinement),
* sensitive privileges (write / delete / send / admin ...) need a
  human gate on the step that uses them,
* grants nobody uses are flagged, so least-privilege stays honest.

Input plan (JSON)::

    {
      "id": "weekly-report",
      "granted_privileges": [
        {"name": "files.read", "scope": "reports/"},
        {"name": "mail.send", "scope": "team@example.com",
         "expires_at": "2026-12-31T00:00:00Z"}
      ],
      "steps": [
        {"id": "read", "privileges": [{"name": "files.read",
                                       "scope": "reports/q4.csv"}]},
        {"id": "send", "gated": true,
         "privileges": [{"name": "mail.send",
                         "scope": "team@example.com"}]}
      ]
    }

A privilege may also be a bare string (``"files.read"``), meaning no
scope. A granted scope of ``"*"`` covers any requested scope; otherwise
the requested scope must equal the granted scope or sit under it as a
path (``reports/`` covers ``reports/q4.csv``).

Usage:
    python3 plan_privilege_check.py plan.json [--now 2026-12-20T09:00:00Z]

Exit code 0 = CONFINED, 1 = findings block approval, 2 = bad input.
Standard library only.
"""

import json
import sys
from datetime import datetime, timezone

SENSITIVE_MARKERS = ("write", "delete", "send", "admin", "execute", "pay")


def _parse_time(value):
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _normalise(privilege):
    """Return {'name':..., 'scope':...} from a string or dict privilege."""
    if isinstance(privilege, str):
        return {"name": privilege, "scope": None}
    if isinstance(privilege, dict) and privilege.get("name"):
        return {"name": privilege["name"], "scope": privilege.get("scope")}
    raise ValueError(f"malformed privilege: {privilege!r}")


def scope_within(requested, granted):
    """True if requested scope is inside the granted scope."""
    if granted == "*":
        return True
    if requested is None:
        return True
    if granted is None:
        return False
    req, grant = str(requested), str(granted)
    if req == grant:
        return True
    return req.startswith(grant.rstrip("/") + "/")


def _is_sensitive(name):
    lowered = name.lower()
    return any(marker in lowered for marker in SENSITIVE_MARKERS)


def check_plan(plan, now=None):
    """Return a report dict: verdict, findings, unused_grants, counts."""
    now = now or datetime.now(timezone.utc)
    findings = []

    def add(severity, code, step_id, message):
        findings.append({"severity": severity, "code": code,
                         "step": step_id, "message": message})

    grants = []
    for raw in plan.get("granted_privileges", []):
        grant = _normalise(raw)
        grant["expires_at"] = raw.get("expires_at") if isinstance(raw, dict) else None
        grants.append(grant)

    steps = plan.get("steps", [])
    by_id = {step.get("id"): step for step in steps}
    used_grants = set()

    for step in steps:
        step_id = step.get("id", "<unnamed>")
        requested = [_normalise(p) for p in step.get("privileges", [])]

        for req in requested:
            matching = [g for g in grants if g["name"] == req["name"]]
            if not matching:
                add("blocker", "ungranted", step_id,
                    f"step '{step_id}' requests '{req['name']}', "
                    "which was never granted to this plan")
                continue
            in_scope = [g for g in matching
                        if scope_within(req["scope"], g["scope"])]
            if not in_scope:
                add("blocker", "scope-widening", step_id,
                    f"step '{step_id}' requests '{req['name']}' at scope "
                    f"'{req['scope']}', outside the granted scope(s) "
                    f"{[g['scope'] for g in matching]}")
                continue
            live = []
            for grant in in_scope:
                expiry = _parse_time(grant["expires_at"])
                if expiry is not None and expiry <= now:
                    add("blocker", "expired-grant", step_id,
                        f"grant '{req['name']}' expired at "
                        f"{grant['expires_at']}, before this check")
                else:
                    live.append(grant)
            for grant in live:
                used_grants.add((grant["name"], grant["scope"]))
            if live and _is_sensitive(req["name"]) and not step.get("gated"):
                add("blocker", "ungated-sensitive", step_id,
                    f"step '{step_id}' uses sensitive privilege "
                    f"'{req['name']}' without a human gate")

        parent_id = step.get("parent_step") or step.get("delegated_from")
        if parent_id:
            parent = by_id.get(parent_id)
            if parent is None:
                add("blocker", "unknown-parent", step_id,
                    f"step '{step_id}' delegates from unknown step "
                    f"'{parent_id}'")
            else:
                parent_privs = [_normalise(p)
                                for p in parent.get("privileges", [])]
                for req in requested:
                    confined = any(
                        p["name"] == req["name"]
                        and scope_within(req["scope"], p["scope"])
                        for p in parent_privs)
                    if not confined:
                        add("blocker", "delegation-escalation", step_id,
                            f"step '{step_id}' holds '{req['name']}' "
                            f"(scope '{req['scope']}') that its parent "
                            f"'{parent_id}' does not — delegation must "
                            "only shrink privileges")

    unused = [g["name"] for g in grants
              if (g["name"], g["scope"]) not in used_grants]
    for name in unused:
        add("warning", "unused-grant", None,
            f"grant '{name}' is never used — drop it (least privilege)")

    blockers = [f for f in findings if f["severity"] == "blocker"]
    return {
        "plan_id": plan.get("id"),
        "verdict": "CONFINED" if not blockers else "ESCALATION",
        "blockers": len(blockers),
        "warnings": len(findings) - len(blockers),
        "unused_grants": unused,
        "findings": findings,
    }


def main(argv):
    args, now, i = [], None, 1
    while i < len(argv):
        if argv[i] == "--now":
            try:
                now = _parse_time(argv[i + 1])
            except (IndexError, ValueError):
                print("usage: plan_privilege_check.py plan.json "
                      "[--now ISO-TIME]", file=sys.stderr)
                return 2
            i += 2
        else:
            args.append(argv[i])
            i += 1
    if len(args) != 1:
        print("usage: plan_privilege_check.py plan.json [--now ISO-TIME]",
              file=sys.stderr)
        return 2
    try:
        with open(args[0], encoding="utf-8") as handle:
            plan = json.load(handle)
        report = check_plan(plan, now=now)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"bad input: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "CONFINED" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
