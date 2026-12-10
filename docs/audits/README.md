# Audits

Each audit describes the repository at one commit. Read the status before
relying on a finding: line numbers and defects are those of that commit.

| Audit | Commit audited | Status |
| --- | --- | --- |
| [Codebase audit, 2026-12-10](codebase-audit-2026-12-10.md) (findings C1–C39) | `b9b46d2` | All findings addressed in v0.1.0 (pull requests #2–#10). C22 was kept as documented behaviour; C34 and C35 were documented and pinned by tests. Tests that cite a finding as "C<n>" refer to this audit. |
| [Documentation audit, 2026-12-10](docs-audit-2026-12-10.md) (findings D1–D24) | `d6dccc3` | All findings addressed in the pull requests that carry the report; the status table at its top says where. One decision is left to the maintainer: the copyright of `inflate.go` and `lzmadec.go` (D22). |
