# Reducing false positives in CrowdSec's auditd detection

Shay · 18 December 2026  
Community Security Research #001 · R5-RC1

A routine Docker health check was enough to trigger `crowdsecurity/auditd-postexploit-exec-from-net` in my environment. The check was successful and the activity benign. Investigating the underlying Linux Audit records led to a proposed change to the scenario, rather than a whitelist for the container or its health check.

In two laboratory captures covering 8,000 health checks, the proposed revision produced **78.23% fewer alerts** than upstream v0.7. All 80 tested positive cases remained detected.

## Why the health check triggers an alert

The upstream scenario looks for network retrieval with curl or wget alongside a shell or an executable in an unusual location, correlating events by parent process ID (PPID).

A container health check can also produce runtime-helper execution records alongside legitimate network retrieval. The helper's executable path, `/runc`, can contribute an execution signal to the scenario even though the activity comes from the container runtime.

The question is not whether curl or runc is trustworthy. It is whether the surrounding audit events provide enough context to distinguish routine runtime activity from a suspicious process chain.

## What Linux Audit records

On runc 1.5.3, the helper's `comm` field contained a number rather than the expected executable name. Start, exec, TTY and health-check tests confirmed that numeric names occur in normal runtime activity.

To investigate this further (E4), I compared a direct `runc exec` with and without `--preserve-fds`.

Actual laboratory output, with timestamps, audit serials and process IDs redacted:

```text
Audit vorher lost 0

=== baseline ===
FD 3 geschlossen
msg=audit([redacted]): success=yes exit=0 ppid=[redacted] pid=[redacted] comm="6" exe="/runc"
Helfer-Ereignisse: 1

=== preserve ===
FD 3 offen
msg=audit([redacted]): success=yes exit=0 ppid=[redacted] pid=[redacted] comm="7" exe="/runc"
Helfer-Ereignisse: 1
Audit nachher lost 0
```

| Measurement | Baseline | Preserved descriptor |
| --- | --- | --- |
| FD 3 | Closed | Open |
| Process name (`comm`) | `6` | `7` |
| Executable (`exe`) | `/runc` | `/runc` |
| Execution successful | Yes | Yes |

Changing the descriptor handling changed the observed process name, while the executable path remained the same. Neither the number nor a successful execution alone establishes that the process is benign.

## The proposed scenario change

R5 evaluates the runtime-helper signal together with its available execution context. It narrows when that helper contributes to an alert, instead of excluding runc or curl from detection altogether.

The parser, PPID grouping and existing blackhole configuration are unchanged. Shell execution and other unusual executable paths remain relevant signals. Audit events remain available to the scenario.

Compared with the previous R4 candidate, R5 adds consistency checks for available exit information and audit-event ordering. The objective is to avoid suppressing suspicious signals when the evidence contradicts the expected runtime context.

## Testing

The scenario was evaluated in an isolated Linux environment using Docker, runc 1.5.3 and CrowdSec `v1.8.3-debian-pragmatic-amd64-8a7a1774`. The reference was the archived Hub scenario v0.7.

### Positive controls (E3)

80 harmless, live-captured execution chains across four variants, comprising 240 audit events. Upstream, R4 and R5 detected all 80 at both one and eight parser workers, without missing or additional alerts.

Native Hub test output (R5-RC1 was labelled F12 in the laboratory):

```text
CROWDSEC_F12_NATIVE=PASS (15/15)
NATIVE_EXIT=0
```

### Benign health checks (E2)

Two separate captures of 4,000 successful scheduled Docker health checks each, collected at accelerated intervals. Linux Audit recorded 56,000 assigned events across the captures; the lost-event counter remained at zero.

Each capture was split into four cohorts of 1,000 checks. Upstream and R5 received byte-identical, hash-verified input within each pair of replays. All 16 runs parsed all 7,008 records in their input, including eight original runtime-context records per cohort.

| Capture | Workers | Health checks | Upstream alerts | R5 alerts |
| --- | ---: | ---: | ---: | ---: |
| 1 | 1 | 1,000 | 202 | 0 |
| 1 | 2 | 1,000 | 241 | 47 |
| 1 | 4 | 1,000 | 212 | 60 |
| 1 | 8 | 1,000 | 240 | 95 |
| 2 | 1 | 1,000 | 206 | 0 |
| 2 | 2 | 1,000 | 170 | 42 |
| 2 | 4 | 1,000 | 142 | 45 |
| 2 | 8 | 1,000 | 112 | 43 |
| **Total** | | **8,000** | **1,525** | **332** |

Original replay summary:

```text
=== GESAMTERGEBNIS ===
Healthchecks: 8000
Upstream: 1525
R5:       332
Reduktion: 78.23 %
REPLAYS=16/16
E2_POOL=COMPLETE
```

The proposed revision generated 1,193 fewer alerts for this benign workload.

## Trade-offs and limitations

R5 recovered eight upstream-positive cases in synthetic consistency tests compared with R4. In a separate replay, this came with an increase in benign alerts from 143 to 234. Seventeen exploratory synthetic cases from an earlier revision remain undetected.

The remaining alerts and variable alert identities under parallel processing need to be considered when interpreting the benchmark. Each worker setting used a distinct cohort, with one replay per version and cohort in the final experiment. The counts measure alerts, not an independent false-positive probability per health check.

No actual attacks were performed. The tests establish retention of the selected positive controls, not universal attack coverage. A context-based exception can still miss cases with indistinguishable telemetry.

## Further work

Process correlation and shell coverage are two separate areas for improvement in the upstream scenario. I would welcome the maintainers' guidance and offer to take ownership of a second PR addressing them.

## References and evidence

- [Official CrowdSec Hub pull request #2063](https://github.com/crowdsecurity/hub/pull/2063)
- [Submitted candidate and regression tests (pinned commit)](https://github.com/MalwhereInWonderland/hub/tree/ebf0af89914e8f9b39871ce5faf892c3977b3009)
- [SHA-256 manifest for the included research artifacts](SHA256SUMS)

- [Pinned upstream CrowdSec Hub revision](https://github.com/crowdsecurity/hub/tree/87e9b85c2ca5e99818e04188cb3d6f44c511e5e9) (scenario v0.7)
- [CrowdSec Hub contribution and testing guide](https://docs.crowdsec.net/docs/contributing/contributing_hub/)

| Artifact | SHA-256 |
| --- | --- |
| Upstream scenario | `3f52e8756f1e7d8aa8cb78fec50971036faf08991465954c1f1f225ae1ac49db` |
| Tested R5 scenario | `988511849e5ce098d9ae933cff3611b6bc432d11dfa0c431fba6f9e77dde222e` |
| Original private pooled summary | `24b710de957f465ba6707b546cc379ca8f696472e7a27535cc5afff591e75938` |

Public evidence consists of sanitized excerpts, aggregate results and suitable regression fixtures. The raw audit logs remain private. The private report checksum is provided for traceability, not as a publicly reproducible dataset.

The original scenario is part of the MIT-licensed CrowdSec Hub. This is a proposed contribution to that existing work.
