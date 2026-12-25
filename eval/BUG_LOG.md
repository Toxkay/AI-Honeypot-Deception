# Bug log (Karim is the tester)

Phase 3 asks D to act as the team's tester: every problem found while running the
system goes here, with the person who owns the fix. One row per problem. Keep the
reproduction short enough that the owner can follow it without asking.

Owners: **Sonosy** (edge, registry), **Karen** (controller, deploy, cage), **Mahmoud**
(decoy app, injector, universe), **Fares** (Brain, prompts), **Karim** (events,
observability).

How to use it:
1. Add a row with status `open`. Message the owner with the row number.
2. When the owner says it is fixed, run the reproduction again. Only the tester
   changes a status to `closed`.
3. Never delete a row. A closed bug is evidence for the report.

| Id | Date | Found by | Owner | Area | What happened | How to reproduce | Severity | Status |
|---|---|---|---|---|---|---|---|---|
| BUG-001 | 2026-12-18 | Karim | Karim | seen-ledger | `vim ~/.aws/credentials` was labelled but not recorded as a read, so a planted token opened in an editor raised no alert | `cat` works, `vim <planted path>` did not | medium | closed (editors and file tools now count as reads) |

Severity: **high** = the demo or a safety property fails. **medium** = a feature
misses a case, with a workaround. **low** = cosmetic or documentation.
