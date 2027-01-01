# Status — NetVigil

## Current state

Parked (confirmed by the user on 2027-01-01). Moved to the Apps team.

- Local network, port and process security watchdog for Windows and Linux: a single Go binary with a CLI and an embedded loopback-only web UI.
- `main` is at `d405081` (2026-12-21), which replaced personal username paths with `[UserName]`. The last feature release is v1.5.0 (`4a6a812`, 2026-12-21): suspicious parent-child spawn alerts and Freeze/Resume Process.
- Checks on `d405081` (Linux, Go 1.27, run 2027-01-01): `go build ./...`, `go vet ./...` and `go test ./...` pass (11 packages with tests, all ok), and a Windows cross-build of `./cmd/netvigil` succeeds. The UI was not launched.
- Branches: only `main`. Open PRs: none. Open issues: none.
- The repo was formerly `netguard`; older local clones may still point at that name, which GitHub redirects.
- Known gaps:
  - `README.md` still describes v1.1.1 and has no notes for v1.2.0–v1.5.0 (the UI reports 1.5.0).
  - The repo has no logic doc or agent rules file (`AGENTS.md`). The project conventions live in the policy library sheet, `projects/netvigil/sheet.md`.
  - No `docs/team/plan.md` or `docs/team/decisions.md` yet.

## Next step

When resumed: bring `README.md` up to v1.5.0 and add a short logic doc from the current code. This is docs only, needs none of the user's time, and goes in one PR.

## Open decisions

- What comes after v1.5.0, if anything. This is the user's call when the project is picked again.

## Waiting on

Nothing. The project is parked by choice.

## How to resume

Read this file, `README.md` and `projects/netvigil/sheet.md` in the policy library, run `go vet ./...` and `go test ./...` to confirm the baseline, then do the next step above.

## Last updated

2027-01-01
