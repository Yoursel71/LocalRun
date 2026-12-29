# LocalRun

LocalRun is a self-contained, local Windows sandbox telemetry platform. A native C#/.NET guest agent captures activity inside an isolated analysis VM, buffers it safely, and streams normalized events to a FastAPI/SQLite backend and React dashboard.

LocalRun is defensive analysis software. It never executes a sample on the host, creates payloads, evades analysis, or adds persistence. Software runs either in your own isolated VM, where you start it yourself, or in the [interactive sandbox](#interactive-sandbox), which starts it in a disposable one.

## Scope

LocalRun is a solid self-hosted sandbox for the common commodity-malware categories: credential/cookie stealers, ransomware, worms, basic RATs, and trojan downloaders. It is a single-operator, single-VM tool by design, and it deliberately does not attempt several things a commercial sandbox like ANY.RUN invests in:

- **Scale.** No thousands of concurrent analyses, no fleet of pre-built VM images.
- **Anti-evasion engineering.** LocalRun runs on real hardware, which sidesteps some sandbox-detection tricks, but there is no dedicated, ongoing effort here to counter sandbox-aware malware that goes dormant when it suspects analysis. That is a permanent, team-sized investment, not a feature.
- **Malware family / config-extractor intelligence.** Detection output is behavioral categories (`rat`, `stealer`, `ransomware`, `worm`, `trojan_downloader`), not family attribution (e.g. "this is RedLine v1.3"). There is no database of prior samples behind it.
- **TLS decrypt or memory dump download.** Not implemented.

Process injection is only partly visible, and keylogging and screen capture are not visible at all. The agent reports threads created in other processes and successful memory-read opens of LSASS. Memory writes, thread hijacking, and hollowing need an ETW provider that Windows reserves for Microsoft-signed ELAM drivers, and this project will not implement or document a way around that check: the same techniques are what real malware uses to blind EDR. Importing a Sysmon capture adds its `CreateRemoteThread`, `ProcessAccess`, and `ProcessTampering` events. Remote thread events were seen on a real Windows 11; an actual injection and an LSASS memory read were not tried there.

## Architecture

```text
Windows analysis VM
  └─ LocalRun guest agent
       ├─ Kernel ETW: process, file, registry, network, image loads
       ├─ DNS Client ETW: DNS queries
       ├─ Windows Event Log: services and scheduled tasks
       └─ Durable NDJSON spool
                  │ HTTP batch ingest
                  ▼
Hyper-V host / lab server
  └─ FastAPI backend ── SQLite
              │
              └─ React dashboard
```

Procmon, Autoruns, Regshot, Sysmon, FakeNet-NG, Wireshark, and tshark are not required for native capture. Existing import parsers remain available as optional compatibility adapters.

## Native telemetry coverage

| Area | Collection | Current events |
| --- | --- | --- |
| Processes | Kernel ETW | Create, terminate, PID/PPID, image path, command line |
| Files | Kernel ETW | Create, write, rename, delete; opens of known browser credential/cookie store filenames are captured as `open_sensitive` even though they are not creates |
| Executable files | ETW + SHA-256 + Authenticode | Best-effort hashing, signature, publisher, and version metadata with path/time caching |
| Registry | Kernel ETW | Key/value create, modify, delete; KCB/open/query lifecycle noise is not buffered |
| Persistence | Registry classification | Specific Run/RunOnce, Winlogon, service image/ServiceDll, IFEO debugger, AppInit DLL, and shell-command values |
| Services | Windows Event Log | Create, modify, delete when emitted by Windows |
| Scheduled tasks | Task Scheduler Operational log | Create, modify, delete |
| Network | Kernel ETW | TCP/UDP connect, send, receive, local/remote endpoints |
| DNS | DNS Client ETW | Query names |
| Images/DLLs | Kernel ETW | Image loads where available |
| Process injection | Kernel ETW threads, process-audit ETW, Sysmon import | Threads created in another process and LSASS memory reads natively. `ProcessTampering` (Sysmon event ID 25) and other process access (8, 10) need an imported Sysmon `.evtx` |
| Windows logs | Security, System, Defender, WMI-Activity | Cleared logs, new users, Defender switched off or given exclusions, permanent WMI subscriptions. These records do not name the responsible process |

Every native event includes an event ID, session ID, UTC timestamp, category, action, relevant process and target fields, and structured metadata.

## Behavioral detection and scoring

LocalRun derives explainable findings from normalized telemetry in `backend/localrun/detection`. The engine combines canonical path, Authenticode/publisher metadata, parentage, command line, user-writable paths, and behavior into a 0–100 process trust score. Trust modifies triage; it is never a filename allowlist. A system-looking executable outside its expected Windows path remains high signal.

Low-confidence browser traffic, first-seen destinations, trusted Windows service activity, and common Temp runtime DLL extraction are retained as explainable background observations instead of dominating Suspicious results. Repeated observations are semantically grouped, while suspicious instances break out individually. Correlations follow parent/child relationships across PIDs and prioritize an inferred or operator-selected sample root.

Detection is deterministic and cached by the latest append-only event generation. Concurrent requests for the same generation share one result. Legacy KCB/open/query observations are excluded before ORM materialization, and identical events inside 50 ms windows are suppressed in detection views; stored raw events are never deleted.

Correlations connect related file, process, registry, DNS, and network observations using PID, PPID, path, and bounded time windows. Examples include dropped-file execution, DNS followed by a connection, and a newly dropped executable making an outbound connection.

Process risk scores use capped, diminishing weights rather than unlimited point addition. The overall verdict uses top findings and correlated behavior chains:

| Score | Verdict |
| --- | --- |
| 0–19 | Clean / Low activity |
| 20–39 | Noteworthy |
| 40–59 | Suspicious |
| 60–79 | High risk |
| 80–100 | Malicious-like behavior |

A finding or score is an investigation aid, not automatic proof of malware. Every result retains rule IDs, reasons, timestamps, targets, related raw event IDs, and evidence.

Beyond the general-purpose rules above, LocalRun detects several specific behavior families, each with its own false-positive regression fixture: browser credential/cookie theft (T1555.003/T1539 -- non-owning process access to a browser's Login Data/Cookies/DPAPI master key, multi-browser enumeration, and access-then-egress); RAT-style command-and-control (a network-connected process spawning a shell, recurring receive-then-spawn patterns, and low-confidence regular beacon intervals); worm/self-replication (a file matching the sample's own hash written elsewhere, removable-drive or network-share writes, `autorun.inf` drops, and modification of a pre-existing executable); and ransomware (a high-volume, multi-directory rewrite burst, renaming many files to one new extension, high-entropy rewritten content, and ransom-note filenames -- corroboration is required before elevation, so an ordinary zip extraction or install does not read as ransomware). These roll up into independent `category_signals` (`rat`, `worm`, `ransomware`, `stealer`, `trojan_downloader`) with their own 0-100 confidence, never a single "is malware" flag -- real samples commonly trigger more than one category at once.

### What happened

The Overview opens with a short story of the capture: one summary sentence, then the steps in order, for example `00:12 padhelper.exe read saved Chrome passwords`. The backend (`backend/localrun/detection/story.py`) writes every sentence from a visible finding, and each step keeps the finding and event IDs behind it. Click a step to see those events and the process. If there is no finding, there is no sentence. Wording stays with what was recorded: a file was *read*, not *stolen*. Times count from the start of the sample when it is known.

Steps carry [MITRE ATT&CK](https://attack.mitre.org/) techniques (Enterprise 20.2, `detection/mitre.py`), and the matrix shows only the techniques seen. Findings that match no technique on their own say so. A connection after reading browser data is not labelled Exfiltration, because the capture does not show what was sent.

### Behavior detections

`backend/localrun/detection/behaviors.py` covers the behaviors below. Each rule has an ATT&CK technique, a malicious test, and an ordinary-use test in `backend/tests/test_behaviors.py`.

| Behavior | Evidence used | Not reported, or not known |
| --- | --- | --- |
| Defender turned off or given an exclusion; firewall turned off | Commands, registry values, Defender log (5001, 5007, 5010, 5012) | Reading settings, turning protection on |
| Event log cleared; backups or recovery disabled | Commands, Security 1102, System 104 | Whether the command succeeded, unless Windows logged it |
| UAC bypass (`ms-settings`, `mscfile`, fodhelper, eventvwr) | Registry handler, unexpected child of an auto-elevating program | Whether rights were granted |
| LSASS memory; SAM, SECURITY, SYSTEM hives | Commands, dump file names, native or Sysmon process access, file opens | Whether opening a locked hive succeeded |
| Discord, Telegram, Steam sign-in files; crypto wallets | File opens by anything but the owning app | What was copied |
| Discovery burst | Four different commands within 60 s from one origin | Commands typed by a person at a prompt |
| Startup folder, WMI subscription, new or hidden user | File, command, registry, Security 4720, WMI-Activity 5861 | Windows' own SCM subscription |
| Remote access tools | Only when a process with high-severity findings created or started one | Tools the user opened or installed |
| Telegram bot API, Discord, paste sites, tunnels | Host name, or a URL on the command line | Browsers and the service's own app; the page, webhook, or content |
| Double extension (`fatura.pdf.exe`); process injection | File names; native remote threads, Sysmon 8, 10, 25 | Memory written without a new thread is not visible natively |

Windows Update, service registration, Microsoft Edge and OneDrive updates, and Windows' own scheduled tasks are kept as background observations. A service or task that appears after the sample starts stays visible, even when a genuine Windows process wrote it.

### Normal Windows processes

Verified Windows processes are left out of the story and hidden in the lists, behind an "N normal Windows processes hidden · Show" row. Raw events are never deleted. The name alone never decides (`detection/windows_noise.py`):

- the full path must be the one Windows uses for that file;
- the parent, when recorded, must be the expected one and must itself be verified;
- a signature, when recorded, must not contradict this. Windows files signed through a catalog can be reported as unsigned, so for well-known files path and parent can be enough. Core files such as `svchost.exe` are rejected if reported unsigned, and files that are not on the list need a valid Microsoft signature and a verified parent.

These are never hidden: anything the sample started (including `powershell`, `cmd`, `rundll32`, `mshta`, `schtasks`), command interpreters, a process with a finding, a process that was injected into or loaded a module from a user-writable folder, and a file written during the capture. The agent reports threads created in other processes and reads of LSASS memory; other injection methods need a Sysmon import.

## Process-centric investigation model

Every analysis is materialized into one normalized `ProcessProfile` per observed PID, making the process the primary investigation object (see `backend/localrun/detection/profiles.py`). Each profile carries identity (pid/ppid/name/image path/command line/user/signature/hash), lifecycle state (running, terminated, or pre-existing), parent and child references, per-process behavior counters (files created/modified/deleted/executed, registry set/created/deleted, persistence events, DNS queries, network connections, command-interpreter events, services, scheduled tasks, module loads, children spawned), semantic command-line tags, a per-process behavior timeline, and a process verdict (Benign / No verdict / Suspicious / Malicious) with a 0–100 score.

Relevance filtering hides empty and trusted-noise processes by default while never deleting telemetry. A process is surfaced when it is the sample root or a descendant, has findings or a suspicious score, executes a command/script/interpreter, touches files/registry/persistence, performs DNS or network activity, registers a service or scheduled task, is unsigned in a user-writable path, or is linked to a suspicious process. Contextual trust (Microsoft signature, protected path, expected parent, browser subprocess, no suspicious behavior) demotes background noise into collapsible Trusted/Background tiers rather than suppressing it by filename.

Command execution is a first-class behavior. Script hosts and LOLBins (`cmd`, `powershell`/`pwsh`, `wscript`/`cscript`, `mshta`, `rundll32`, `regsvr32`, `schtasks`, `sc`, `attrib`, `certutil`, `bitsadmin`, `curl`/`wget`, `reg`, and more) get derived semantic tags such as *Encoded PowerShell*, *Hidden window*, *ExecutionPolicy bypass*, *Hides file attributes (+h/+s)*, *Creates scheduled task*, *Deletes volume shadow copies*, and *Launches payload from user-writable path*. Registry actions are normalized to CreateKey/SetValue/DeleteKey/DeleteValue and persistence classes are separated as a high-priority section.

Triage API endpoints are available under each analysis:

- `GET /api/analyses/{id}/triage` — retrieve findings, verdict, chains, process risks, process profiles, IOCs, and the story from one cached analysis pass.
- `GET /api/analyses/{id}/story` — the What happened story: headline, steps with finding and event IDs, and the ATT&CK matrix.
- `GET /api/analyses/{id}/events?ids=1,2,3` — the exact events behind a step.
- `GET /api/analyses/{id}/process-profiles` — list per-process profiles (add `relevant_only=true` to hide background/trusted noise).
- `GET /api/analyses/{id}/process-profiles/{pid}` — retrieve one process with grouped files, registry, persistence, DNS, connections, modules, YARA hits, and its behavior timeline.
- `GET /api/analyses/{id}/report?format=json|markdown` — a full analyst report (what happened, verdict, sample chain, per-process behavior, persistence, defanged key indicators, YARA); Markdown is downloadable.
- `GET /api/analyses/{id}/sigma?download=true` — Sigma-style detection rules derived from the analysis's confirmed behaviors, as JSON or a downloadable `.yml`.

### Enrichment and export (Phase 2)

YARA matches are attached to the file rows they hit and to the owning process, contribute a `yara_hits` counter, add a timeline entry, and lift the process out of the trusted-noise tier. The dashboard surfaces them as badges on file rows, on the process details header, and in the IOC explorer. A **Signature & trust enrichment** view lists process images by signing state (unsigned / unknown / signed·valid, with publisher and trust score) as supporting evidence — never as a sole verdict.

The **Attack timeline** view renders one swimlane per relevant process, ordered malicious-first, with time-positioned behavior markers colored by category so an analyst can see the intrusion unfold at a glance. The **IOC explorer** adds type/risk/sample-tree filters, value search, per-indicator process pivots, YARA badges, and defanged copy.

Two exports turn an analysis into shareable artifacts. The **investigation report** (Markdown or JSON) captures the verdict, the suspicious-process chain with command lines and behavior counts, persistence, correlated chains, YARA, and a defanged key-indicator table. The **Sigma export** derives experimental `process_creation`/`registry_set`/`network_connection` detections from confirmed behaviors (encoded/hidden PowerShell, LOLBin download tools, shadow-copy deletion, Run-key persistence, user-writable execution, name masquerade, dropped-executable network access) as a starting point for detection engineering — validate before deployment.
- `GET /api/analyses/{id}/findings` — filter by severity, category, process, or search text.
- `GET /api/analyses/{id}/findings/{finding_id}` — retrieve a finding with its evidence.
- `GET /api/analyses/{id}/verdict` — retrieve the explainable overall score and summary counts.
- `GET /api/analyses/{id}/chains` — retrieve correlated behavior chains.
- `GET /api/analyses/{id}/process-risk` — retrieve per-process scores and reasons.
- `GET /api/analyses/{id}/iocs` — filter derived indicators by type, risk, or search text.
- `PUT /api/analyses/{id}/root-process` — set or clear the operator-selected sample process.
- `GET /api/yara/status` — show optional YARA availability, loaded rule count, and isolated compilation errors.

Existing analysis, event, import, and native-agent ingest endpoints remain backward compatible.

Live event polling uses `GET /api/analyses/{id}/events?after_id=...` and retains only a bounded recent window in the browser. Summary/process data and triage results refresh at slower independent intervals. Set `LOCALRUN_PERF_LOG=1` on the backend to print concise development timing diagnostics for events, summaries, and detection cache hits/misses.

## Requirements

Host/backend:

- Windows, Linux, or macOS with Python 3.11+
- Node.js 18+ for the dashboard

Windows analysis VM:

- Windows 10/11 or Windows Server
- .NET 8 runtime; .NET 8 SDK is needed to build the agent
- An elevated Administrator terminal for kernel ETW capture
- Network access only to the configured LocalRun backend, if live streaming is enabled

## Quick start

### 1. Start the backend on the host

```powershell
cd backend
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
$env:LOCALRUN_AGENT_TOKEN = "replace-with-a-lab-only-token"
.venv\Scripts\uvicorn localrun.main:app --host 0.0.0.0 --port 8000
```

Clients other than the host itself can only reach the token-protected `/api/agent/*` endpoints, so software in the VM cannot read or edit analyses. Open the dashboard on the host; set `LOCALRUN_ALLOW_REMOTE_UI=1` only if you need it from another trusted machine.

Allow TCP port `8000` only on the isolated Hyper-V/lab network. Do not expose this development server to the internet. API documentation is available at `http://localhost:8000/docs`.

Optional local YARA scanning can be enabled with `pip install -e ".[dev,yara]"`. Built-in rules are defensive combination rules; no community rules are downloaded. Set `LOCALRUN_YARA_RULE_DIR` to load additional local `.yar`/`.yara` files. A broken external rule is reported and does not stop analysis.

### 2. Start the dashboard on the host

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

### 3. Build the guest agent

Inside the Windows analysis VM:

```powershell
cd agent\LocalRun.Agent
dotnet publish -c Release -r win-x64 --self-contained false
```

To publish a build that carries its own .NET runtime, use `--self-contained true`.

### 4. Start and stop capture

Open an elevated Administrator PowerShell inside the VM. Replace `HOST_LAB_IP` with the backend address reachable through the isolated lab switch:

```powershell
.\bin\Release\net8.0-windows\win-x64\publish\LocalRun.Agent.exe `
  --endpoint http://HOST_LAB_IP:8000 `
  --token "replace-with-a-lab-only-token" `
  --name "case-001"
```

The agent creates a unique session and begins capture immediately. Start the software being analyzed using your existing lab procedure. Press `Ctrl+C` to stop capture and close the backend session cleanly.

The agent never launches a sample itself.

### Demo case and recording view

A synthetic infostealer case (`DEMO: fake controller app`) is created on first start. It is hand-written telemetry with reserved addresses; no sample is included or needed.

**Recording view** in the header enlarges the dashboard and masks user names, host names, IPs, domains, and hashes for screen capture. Masking is best effort: check the footage before publishing. The Events CSV, Markdown report, and Sigma rules downloaded from this view are masked too. Masked Sigma rules are for showing, not for detection: a masked value no longer matches.

## Buffering and offline export

Events are appended before transmission to:

```text
%ProgramData%\LocalRun\captures\<session-id>\events.ndjson
```

Successful batches are acknowledged locally. Temporary connection failures are retried without dropping buffered events. To disable backend delivery and retain only the structured export:

```powershell
LocalRun.Agent.exe --endpoint off --name "offline-case"
```

Run `LocalRun.Agent.exe --help` for all agent options. `LOCALRUN_ENDPOINT` and `LOCALRUN_AGENT_TOKEN` can also be supplied as environment variables.

## Dashboard

The dashboard provides:

- A What happened story with evidence behind every step and a MITRE ATT&CK matrix of the techniques seen
- Explainable overview score and top contributing findings
- Suspicious-behavior triage and correlated behavior chains
- Confidence, primary verdict reasons, and an expandable suppressed-background count
- Unified raw-event and detection timeline
- Sample-root selection and a process-first tree with inline command lines, verdict badges, file/registry/network/persistence counters, auto-collapsed trusted branches, and Trusted/Background/All-raw toggles
- A process details panel (Summary, Files, Registry, Persistence, Network, Children, Modules, Findings, Timeline) with a copyable command line and a per-process behavior timeline
- A Suspicious view that highlights the actual bad chain process-by-process (command line, dropped file, persistence, outbound network, related findings) instead of a flat alert dump
- Grouped file activity by process and path, and normalized registry operations, with high-interest path badges (AppData/Temp/Startup/Downloads/ProgramData)
- Process, file, registry, service, scheduled-task, persistence, network, and DNS filters
- Important/persistence registry separation without removing raw activity
- Dedicated IOC pivots for hashes, domains, IPs, ports, executable paths, and registry keys
- Defensive YARA/signature results with hash and process association, attached to file rows and owning processes, plus a signature/trust enrichment view
- A process-swimlane attack timeline and an IOC explorer with filters, pivots, and defanged indicators
- Event CSV export, plus downloadable Markdown investigation reports and Sigma-style derived detection rules
- Event detail inspection
- Lab Safety warnings and optional evidence/lab-context import

Live captures poll for new events every two seconds. Imported analyses and completed captures remain available from SQLite.

## Optional compatibility imports

The dashboard can still import:

- Sysmon `.evtx`
- Procmon and Autoruns `.csv`
- Regshot and FakeNet-NG `.txt`/`.log`
- `.pcap`/`.pcapng`

PCAP import alone requires Wireshark `tshark` on `PATH`, or `TSHARK_PATH`. These adapters are optional and are not part of the native telemetry pipeline.

`samples/lab-context-benign.json` can be imported from the Lab posture card. It is analyst-provided metadata; LocalRun does not probe guests or implement VM-evasion behavior.

## Recommended Hyper-V lab isolation

Use a dedicated VM and an Internal virtual switch named `LocalRun-Lab`:

```text
Host vEthernet (LocalRun-Lab): 10.10.10.1/24
Analysis guest:                 10.10.10.2/24
Default gateway:                none
DNS server:                     none
NAT / Internet access:          none
Allowed flow:                   10.10.10.2 → 10.10.10.1 TCP 8000 only
```

Example host setup from an elevated PowerShell:

```powershell
New-VMSwitch -Name "LocalRun-Lab" -SwitchType Internal
New-NetIPAddress -InterfaceAlias "vEthernet (LocalRun-Lab)" -IPAddress 10.10.10.1 -PrefixLength 24
New-NetFirewallRule -DisplayName "LocalRun agent ingest" -Direction Inbound -Action Allow `
  -Protocol TCP -LocalPort 8000 -LocalAddress 10.10.10.1 -RemoteAddress 10.10.10.2
```

Configure the guest address manually as `10.10.10.2/24` with no gateway and no DNS server. Do not enable Internet Connection Sharing, NAT, or routing on this switch. Keep the host firewall enabled and block the guest from LAN addresses and unrelated host services.

Also recommended:

- Disable shared folders, host-drive redirection, clipboard sharing, drag/drop, and unnecessary USB passthrough.
- Never mount personal host folders in the guest.
- Use a dedicated analysis VM with no personal credentials or data.
- Create a clean checkpoint before each test and record its name in Lab Safety metadata.
- Stop capture, preserve required evidence, and revert the checkpoint after analysis.

Lab Safety metadata can record isolation, Internet access, gateway/DNS presence, checkpoint age, shared resources, and agent version. Warnings are prominent but do not block telemetry capture.

## Security and privacy model

- The guest agent observes only; it does not launch samples. In the interactive sandbox a separate program, the runner, opens the submitted file, and only in a guest that proves to be the sandbox image.
- LocalRun never disables Defender, antivirus, AMSI, UAC, or the firewall.
- LocalRun does not implement security bypasses, VM-evasion, persistence injection, sandbox escape, or host execution.
- Telemetry and derived findings stay in the configured local SQLite database and guest spool unless the analyst exports them.
- Command lines, paths, domains, IP addresses, and registry keys may contain sensitive lab data; protect the database and exports accordingly.
- Configure `LOCALRUN_AGENT_TOKEN` and expose port 8000 only to the isolated guest address.

## False positives

Administrative scripts, software installers, enterprise management tools, and legitimate updaters can trigger individual rules. Review parent process, command line, path, timestamp, related event IDs, and behavior chains before drawing a conclusion. Public DNS use, HTTPS on port 443, or PowerShell by itself is not classified as malicious.

## Development checks

```powershell
cd backend
.venv\Scripts\python -m pytest -q

cd ..\frontend
npm run build

cd ..\agent\LocalRun.Agent
dotnet build -c Release

cd ..\LocalRun.Agent.Tests
dotnet test -c Release

cd ..\LocalRun.Runner.Tests
dotnet test -c Release
```

## Interactive sandbox

Submit a file, watch it in a disposable Windows VM inside the dashboard, and get the report. Linux host only.

### Setup

You need a Linux x86-64 computer with KVM (`/dev/kvm` usable by your user), 16 GB of memory, 80 GB of free disk space, `xorriso`, the Virtual Machine Manager Flatpak (`org.virt_manager.virt-manager`, which brings QEMU, swtpm, and UEFI firmware), a .NET 8 SDK, and your own Windows 11 ISO.

```sh
sandbox/build-image.sh /path/to/Windows11.iso
```

The script needs no root, installs no packages, and changes no service, group, or firewall rule. It reads the ISO without changing it, picks the edition from `install.wim` (Enterprise, then Pro, then the others), installs it without questions into a new virtual disk, adds the agent and the runner, and shuts the VM down. The VM has no way out while it is built. Afterwards the disk is read-only: every run writes to its own overlay, which is deleted with the run. The image is never started again; to update it, build a new one with `--replace`.

LocalRun sets no product key and works around no activation. A consumer edition stays unactivated, with Microsoft's watermark and limits. Whether your license allows this use is for you to check.

Then open **New analysis**, run the isolation self-test once, and submit a file.

### Isolation

- QEMU runs in a Flatpak sandbox with no network at all. It sees the read-only image and the folders of the current run, not your home directory.
- Inside, its user-mode network is restricted. The only opening is `10.10.10.1:8000`, which leads to a Unix socket where the backend serves `/api/agent/*` and nothing else. There is no bridge, no tap device, and no firewall rule that could be missing after a restart.
- What a guest writes ends with the run. Its disk copy cannot grow past 15 GB, so a sample cannot fill yours.
- No shared folder, clipboard, drag and drop, sound, USB passthrough, or guest agent channel. The screen and the control socket are Unix sockets in a folder that only your user can open.
- The self-test runs inside Windows before every file: the agent address must answer, and the Internet, the LAN router, the host's SSH and dashboard ports, DNS, IPv6, and the dashboard API must not. Submission stays disabled until it has passed since the host was last started. Any failed or missing check ends the run.
- Paths in a sandbox capture come from the guest, so LocalRun never opens them on the host.

Rules the code enforces:

- A submitted file is stored as `<sha256>.bin`, readable only by its owner, in `~/.local/share/localrun/sandbox` (`LOCALRUN_SANDBOX_DIR` changes it; a folder inside a Git repository is refused). LocalRun never opens or unpacks it on the host.
- Every run has its own token, valid for one session.
- The sandbox endpoints accept only this computer and the dashboard's own pages, even with `LOCALRUN_ALLOW_REMOTE_UI=1`.
- The runner refuses to work unless a marker from the image, the VM's hardware serial number, and exactly one run disc agree.
- One run at a time, 10 minutes at most. "Finished" is recorded only after the VM is gone; if it cannot be removed, new runs are blocked.

### Limits

- A sample in the guest can read the run token and send false events about itself.
- The guest does not hide that it is a virtual machine. A sample that checks for one may stay quiet.
- Without Internet access, a downloader shows what it tries to reach, not what it would have fetched.
- QEMU, KVM, and the firmware are the wall between a sample and your computer. Keep them updated.
- The screen is not masked in recording view, so it starts blurred there.
- Submitted files and screenshots stay until you delete them.

### What was tested

On one Linux computer with Windows 11 Pro, build 26300, Turkish:

| Test | Result |
| --- | --- |
| Building the image from the ISO | About 20 minutes without any input, 17 GB on disk, Defender's real-time protection on |
| Isolation self-test | 8 of 8 checks as expected, about 20 to 45 seconds with the start of Windows |
| A harmless program that writes to AppData, adds its own Run key, and connects to `10.10.10.1:8000` | All of it is recorded; the autostart entry and the connection are steps in What happened |
| A harmless script with a scheduled task, a Startup file, a Run value, and a copied program | All four appear as steps |
| Five minutes of an idle Windows | Verdict 0, no findings, in about 34,000 recorded events |
| After every run | No VM process, disk copy, run disc, or socket is left |

No malware was used. Not tested: other Windows editions and languages, other Linux distributions, and samples that attack the virtual machine itself.

### Removal

Stop LocalRun and delete `~/.local/share/localrun/sandbox`. That removes the Windows image, submitted files, and screenshots. Nothing else was changed on the computer.

## Current limitations

- A lookup without a connection is listed under Network and the indicators, not as a step in What happened.
- Kernel ETW capture requires Administrator privileges.
- ETW payload availability and event naming can vary between Windows builds.
- Windows reuses the PID of a process that ended. The agent then reports the next owner as the PID plus 1, 2, or 3, numbers that Windows never uses. Imported logs do not get this treatment.
- A write to a file that was opened before the capture started may have no name, and is then left out.
- Executable hashing is best-effort and requires the file to remain readable.
- Authenticode/version enrichment is asynchronous and best-effort; catalog or chain verification can be reported as unknown when Windows cannot validate it locally.
- Backend YARA scanning only examines artifact paths accessible on the backend. Guest-only paths remain associated by telemetry/hash but cannot be scanned until evidence is copied or imported deliberately.
- Service deletion and scheduled-task events depend on the relevant Windows logs being emitted and enabled.
- Network telemetry records connection metadata, not packet contents.
- A restarted agent creates a new session; it does not yet automatically resume an older spool.
- Detection is recalculated when the latest event ID changes; the result is cached and single-flight, but very large continuously active captures may still benefit from persisted incremental findings in a future release.
- Rules are intentionally compact and explainable; they are not a replacement for an antivirus engine or analyst review.

## Dependencies and licenses

No third-party source is copied into this repository. Runtime dependencies are consumed as packages or optional subprocesses: FastAPI (MIT), Uvicorn (BSD-3-Clause), SQLAlchemy (MIT), Pydantic (MIT), python-evtx (Apache-2.0), python-multipart (Apache-2.0), optional yara-python (Apache-2.0), Microsoft.Diagnostics.Tracing.TraceEvent (MIT), System.Diagnostics.EventLog (MIT), React (MIT), Vite (MIT), TypeScript (Apache-2.0), lucide-react (ISC), and noVNC (MPL-2.0). Wireshark/tshark is used only by the optional PCAP adapter and is GPL-2.0-or-later.
