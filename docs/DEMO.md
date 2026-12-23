# Two-minute walkthrough
1. Launch the isolated workspace. Show the preloaded topology and no observations at first.
2. Generate three healthy requests; show actual request spans across the six services.
3. Inject the bounded payments error, generate more traffic, and observe a grouped incident.
4. Start investigation; inspect originating error evidence vs upstream 502s, ranked hypotheses and runbook.
5. Review the exact restore action, risk, preconditions and verification. Approve only the synthetic action.
6. Observe fresh requests passing, the resolved incident, and its postmortem with evidence IDs.
7. Show the actual evaluation report and its limitations. Do not describe synthetic accuracy as production accuracy.

Suggested portfolio bullets (use only verified results):
- Implemented a telemetry-driven incident lifecycle, correlating request traces and deterministic alerts across six synthetic commerce services.
- Built governed, tenant-scoped remediation with explicit approval, scoped restoration, fresh-traffic verification, and auditable postmortems.
- Created a responsive incident-console UI and reproducible fault evaluation harness; cite measured results only after tests complete.
