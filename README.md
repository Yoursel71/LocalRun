# LocalRun

LocalRun is a self-contained, local Windows sandbox telemetry platform. A native C#/.NET guest agent captures activity inside an isolated analysis VM, buffers it safely, and streams normalized events to a FastAPI/SQLite backend and React dashboard.

LocalRun is defensive analysis software. It does not execute samples, create payloads, evade analysis, or add persistence. The analyst remains responsible for starting and controlling software inside the isolated VM.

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
| Files | Kernel ETW | Create, write, rename, delete |
| Executable files | ETW + SHA-256 + Authenticode | Best-effort hashing, signature, publisher, and version metadata with path/time caching |
| Registry | Kernel ETW | Key/value create, modify, delete; KCB/open/query lifecycle noise is not buffered |
| Persistence | Registry classification | Specific Run/RunOnce, Winlogon, service image/ServiceDll, IFEO debugger, AppInit DLL, and shell-command values |
| Services | Windows Event Log | Create, modify, delete when emitted by Windows |
| Scheduled tasks | Task Scheduler Operational log | Create, modify, delete |
| Network | Kernel ETW | TCP/UDP connect, send, receive, local/remote endpoints |
| DNS | DNS Client ETW | Query names |
| Images/DLLs | Kernel ETW | Image loads where available |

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

Triage API endpoints are available under each analysis:

- `GET /api/analyses/{id}/triage` — retrieve findings, verdict, chains, process risks, and IOCs from one cached analysis pass.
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

- Explainable overview score and top contributing findings
- Suspicious-behavior triage and correlated behavior chains
- Confidence, primary verdict reasons, and an expandable suppressed-background count
- Unified raw-event and detection timeline
- Sample-root selection and a process tree that prioritizes suspicious ancestry while grouping trusted service/browser instances
- Process, file, registry, service, scheduled-task, persistence, network, and DNS filters
- Important/persistence registry separation without removing raw activity
- Dedicated IOC pivots for hashes, domains, IPs, ports, executable paths, and registry keys
- Defensive YARA/signature results with hash and process association when the backend can access an artifact
- Event detail inspection and CSV export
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

- The guest agent observes only; it does not launch samples.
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
```

## Current limitations

- Kernel ETW capture requires Administrator privileges.
- ETW payload availability and event naming can vary between Windows builds.
- Executable hashing is best-effort and requires the file to remain readable.
- Authenticode/version enrichment is asynchronous and best-effort; catalog or chain verification can be reported as unknown when Windows cannot validate it locally.
- Backend YARA scanning only examines artifact paths accessible on the backend. Guest-only paths remain associated by telemetry/hash but cannot be scanned until evidence is copied or imported deliberately.
- Service deletion and scheduled-task events depend on the relevant Windows logs being emitted and enabled.
- Network telemetry records connection metadata, not packet contents.
- A restarted agent creates a new session; it does not yet automatically resume an older spool.
- Detection is recalculated when the latest event ID changes; the result is cached and single-flight, but very large continuously active captures may still benefit from persisted incremental findings in a future release.
- Rules are intentionally compact and explainable; they are not a replacement for an antivirus engine or analyst review.

## Dependencies and licenses

No third-party source is copied into this repository. Runtime dependencies are consumed as packages or optional subprocesses: FastAPI (MIT), Uvicorn (BSD-3-Clause), SQLAlchemy (MIT), Pydantic (MIT), python-evtx (Apache-2.0), python-multipart (Apache-2.0), optional yara-python (Apache-2.0), Microsoft.Diagnostics.Tracing.TraceEvent (MIT), System.Diagnostics.EventLog (MIT), React (MIT), Vite (MIT), TypeScript (Apache-2.0), and lucide-react (ISC). Wireshark/tshark is used only by the optional PCAP adapter and is GPL-2.0-or-later.
