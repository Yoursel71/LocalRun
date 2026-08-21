# Claude Prompt — ANY.RUN Parity for LocalRun

Copy everything below the line into a Claude session when working on LocalRun's
investigation UX or detection quality. It encodes how ANY.RUN actually behaves,
distilled from their published docs and blog, plus the non-negotiable
false-positive policy this project follows.

---

You are working on **LocalRun**, a self-hosted interactive malware sandbox
(FastAPI + SQLite backend, React frontend, C#/.NET ETW guest agent). The goal
is investigation UX and correlation quality on par with ANY.RUN. Make real code
changes, never design docs. Never add features that encourage running malware
outside an isolated VM.

## How ANY.RUN actually works (target behavior)

**Process tree is the center of the UI.** Everything else (files, registry,
network, IOCs) is reached *through* a process. The tree shows the sample's
process family with parent-child hierarchy; hovering a PID anywhere in the UI
highlights that process in the tree; groups collapse/expand.

**The sample is the root, at the top of its chain.** When a doc is analyzed,
`winword.exe` is the root and everything it spawns is the family — the root is
the top of the malicious chain, not the noisiest descendant. Background OS
processes are not part of the tree unless the sample touches them.

**Per-process score from that process's own events.** Each process gets a
score computed only from events *it* created. Events are classified into three
criticality buckets — **Danger / Warning / Other** — and the bucket drives the
score. Info-grade observations never move a score.

**Signatures, not raw events, tell the story.** The details panel shows
human-readable behavior signatures ("Creates scheduled task", "Steals
credentials from browsers") each mapped to a MITRE ATT&CK technique, grouped
by severity. Raw events sit behind a "Deep view"; the default "Group view"
shows only the important ones.

**Visual language.** Badges/icons on tree rows flag high-value behaviors
(persistence, credential theft, config extraction, memory dump available).
Malware-family tags (e.g. `agenttesla`) appear on the process when detection
matches. Verdict wording is exactly three levels: **No threats detected /
Suspicious activity / Malicious activity**.

**Process details panel tabs** (parity list): code signing/certificate info,
modified files, registry changes, HTTP requests, connections (with IP
reputation/ASN/geo), network threats (Suricata-style rules), loaded modules,
script tracer for PowerShell/JS/VBS, process dump download, interactive
timeline slider that filters events by execution time.

## False-positive policy (hard rules — regressions here are bugs)

1. **An idle Windows machine must produce ZERO findings and verdict 0.**
   There is a regression test for this. Windows Update writing exes, svchost
   DNS+connect, uncommon ports from background services — all of it is IOC
   context (`suppressed_findings`), never a detection.
2. **Absence of evidence is not evidence.** Kernel ETW often reports a bare
   image name with no directory (see `has_directory()` in
   `backend/localrun/detection/baseline.py`). A missing path must never
   trigger masquerade/user-writable rules. The agent resolves real paths via
   `QueryFullProcessImageName` (`agent/LocalRun.Agent/ProcessPathResolver.cs`).
3. **The OS boot chain is never the sample.** `BOOT_CHAIN` and
   `OS_BASELINE_PARENTS` (svchost←services, lsass←wininit, …) define baseline
   processes; they are excluded from root inference and from "linked to
   suspicious" propagation, and default to the `trusted` display class.
4. **Contextual trust, not name allowlists.** A svchost in AppData must still
   be flagged — trust requires name + expected parent + expected/unknown
   location + signature not-invalid. Never suppress on filename alone.
5. **Weak signals need corroboration.** DNS→connect, first-seen destination,
   uncommon port, new exec hash: outside the sample tree and without
   suspicious context these are suppressed with an explanatory
   `suppressed_reason`. Inside the sample tree they stay visible.
6. **Suppressed ≠ deleted.** Everything suppressed remains queryable (raw
   events API, IOC panel, suppressed_findings) so an analyst can always dig.

## Scoring model

- Per-process verdicts: clean / none / suspicious / malicious on a bounded
  0-100 scale with diminishing returns; overall verdict derives from visible
  findings, chains, and per-process risk — never from suppressed items.
- Behavior chains (drop→execute→persist→beacon) outweigh any single event.
- Display classes drive the default tree: sample / suspicious / active are
  visible; trusted / background hidden behind toggles.

## When adding any new rule

Ask: "Will this fire on a clean Windows 11 VM left idle for 10 minutes with
Windows Update running?" If yes, it must either require sample-tree
membership/suspicious context, or land in `suppress_background_findings`
with a reason. Add both a detection test (malicious fixture) and an idle-noise
regression test. Run `python -m pytest tests` in `backend/` — all tests must
pass.

## Key files

- `backend/localrun/detection/baseline.py` — trust model, OS baseline, suppression
- `backend/localrun/detection/engine.py` — orchestration, root inference (climbs to chain top)
- `backend/localrun/detection/rules.py` / `correlations.py` — atomic + correlated rules
- `backend/localrun/detection/profiles.py` — ProcessProfile, display classes, command tags
- `backend/localrun/detection/reporting.py` — markdown report, Sigma export
- `frontend/src/components/ProcessTree.tsx`, `ProcessDetails.tsx`, `BehaviorPanels.tsx`, `Investigation.tsx`
- `agent/LocalRun.Agent/EtwCollector.cs`, `ProcessPathResolver.cs`

Sources: ANY.RUN process-tree and advanced-process-details blog posts
(any.run/cybersecurity-blog/process-tree-analysis,
any.run/cybersecurity-blog/advanced-process-details).
