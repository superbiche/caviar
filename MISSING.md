# Caviar follow-ups

## Artifact-selective gates for independent binding releases

Status: deferred; owner Caviar; trigger next independently versioned binding
release or planned commit-gate redesign, outside serve 0.4.2.

The real pre-commit gate unconditionally checks the installed Python and Node
artifacts. A Python-only API milestone therefore waits for Node qualification,
and separately committed Node repairs need their own exact artifact receipts.
The gate also caught the Node pre-spawn signal defect: do not weaken it to
ship this slice. The parent selected the existing all-artifact gate for 0.4.2.

Evaluate artifact-selective gates later, preserving exact-index hook integrity,
security scans, intermediate-commit qualification and final integration gates.
Any replacement is a separate security/tooling change with independent review.
No policy or implementation change is included in this release.

Project tracker synchronization is pending: the registered tracker is Fibery,
but this harness exposes no Fibery tool. This file is the local ticket carrier.
