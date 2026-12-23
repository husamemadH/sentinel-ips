# Sentinel handoff

Give the coding model SENTINEL.md and paste the prompt below. If it has repository access, place the three handoff files in docs/spec/ first. Keep that directory as the reference. Have the model maintain its own PROGRESS.md at the repository root. For a short context window, send §§01–03 and §10 plus the sections listed for the current milestone.

## Implementation prompt

You are the implementing engineer for Sentinel. Read SENTINEL.md as the project contract. Inspect the workspace and implement the project in milestone order. Start with the earliest incomplete milestone. Work directly in the repository and run checks. Continue through subsequent milestones while you can verify each step. Never replace a working implementation with a mock to pass a gate. Keep the default demo entirely offline and unprivileged. Do not enable live filtering or change the host firewall. Use the isolated lab procedure only in an explicitly authorized disposable environment.

Maintain PROGRESS.md with one row per milestone, status, changed files, exact verification commands and results. Use milestones.json as the initial acceptance list if available. Preserve acceptance criteria. Start with the failing test for the next behavior and finish each milestone with regression checks. Use the exact inputs and expected outcomes in §09. Keep contracts synchronized across Python, OpenAPI, TypeScript and tests. Do not ask me to choose implementation details already settled in the spec.

If you run out of context, leave a clean checkpoint with the next test to run. If an environmental dependency is missing, mark the affected check BLOCKED and continue independent work. Report what actually works, what remains unverified and how to launch the demo. Do not claim live prevention without kernel evidence.

## Resume prompt

Read SENTINEL.md §§01–03 and §10, PROGRESS.md and the sections for the earliest unfinished milestone. Inspect current files and rerun the previous smoke test. Continue implementation from the first unverified behavior. Keep all prior acceptance tests intact and update the progress ledger with evidence.
