# Architecture Decision Records

ADRs lock structural decisions for x0x-symphony. New ADRs are numbered
sequentially. Status values: **Proposed**, **Accepted**, **Superseded by
NNNN**, **Deprecated**.

| #    | Title                                          | Status   |
|------|------------------------------------------------|----------|
| 0001 | Tracker abstraction                            | Accepted |
| 0002 | Sharded ownership with TTL fallback            | Accepted |
| 0003 | No external tracker in v1.0                    | Accepted |
| 0004 | x0x TaskList CRDT as the symphony backbone     | Accepted |
| 0005 | Consent-gated network dispatch (per-task approval) | Accepted |
| 0006 | Native sandbox extraction (`saorsa-sandbox`) with Linux Landlock launcher | Accepted |
| 0007 | Agents run in a strict sandbox, set up by the machine's owner | Proposed |
