# Security static-scan baseline

**Tool:** bandit (installed as a dev tool; not a runtime dependency)
**Scope:** `core/`, `security/`, `integrations/` — 21,695 LOC
**Last run:** 2026-12-01 (commit post-`9a26b66`)

## Result

- **High severity: 0**
- Medium severity: 7 (all reviewed; see triage below)
- Low severity: 19 (informational: subprocess/ asserts in tests, weak-hash usage
  in fixture code paths guarded by explicit fail-closed comments)

## Medium-severity triage (all reviewed, none actionable)

| Finding | Location | Triage |
|---|---|---|
| B310 `urlopen` scheme audit | `core/cli.py:501`, `core/service/local_client.py:44,89`, `core/service/systemd.py:147` | **False positive.** All four URLs are `http://127.0.0.1:<port>` loopback-only health/auth endpoints. The port is validated (`1 <= port <= 65535` in `LocalAuthorizationClient.__init__`; argparse `int` elsewhere) and the product's stated network posture is loopback-only control plus outbound HTTPS. No attacker-controlled scheme is reachable: the scheme is a literal constant in each call site. |
| B608 SQL string construction | `core/memory/store.py:166,195,205` | **False positive.** The interpolated fragments are: (a) a whitelist-enforced column name (`if column not in ("case_id","task_id"): raise ValueError("unsupported scope")` immediately before the f-string), and (b) boolean clause lists built only from literal strings joined with `AND`, with every dynamic value passed as a bound `?` parameter. No user-controlled identifier reaches the SQL text. |

## Re-running

```
python -m bandit -r core security integrations -ll
```

Gate for new code: no new Medium/High findings without an updated row in this
table. High severity findings are release blockers.
