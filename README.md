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
| Executable files | ETW + SHA-256 | Best-effort hashing after creation |
| Registry | Kernel ETW | Create, modify, delete |
| Persistence | Registry classification | Run/RunOnce, Winlogon, Services, TaskCache changes |
| Services | Windows Event Log | Create, modify, delete when emitted by Windows |
| Scheduled tasks | Task Scheduler Operational log | Create, modify, delete |
| Network | Kernel ETW | TCP connects, UDP sends, local/remote endpoints |
| DNS | DNS Client ETW | Query names |
| Images/DLLs | Kernel ETW | Image loads where available |

Every native event includes an event ID, session ID, UTC timestamp, category, action, relevant process and target fields, and structured metadata.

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

- Live event timeline
- Hierarchical process tree
- Process, file, registry, service, scheduled-task, persistence, network, and DNS filters
- Destination IP, port, domain, and file-hash IOC summaries
- Event detail inspection and CSV export
- Optional evidence import and lab-context metadata

Live captures poll for new events every two seconds. Imported analyses and completed captures remain available from SQLite.

## Optional compatibility imports

The dashboard can still import:

- Sysmon `.evtx`
- Procmon and Autoruns `.csv`
- Regshot and FakeNet-NG `.txt`/`.log`
- `.pcap`/`.pcapng`

PCAP import alone requires Wireshark `tshark` on `PATH`, or `TSHARK_PATH`. These adapters are optional and are not part of the native telemetry pipeline.

`samples/lab-context-benign.json` can be imported from the Lab posture card. It is analyst-provided metadata; LocalRun does not probe guests or implement VM-evasion behavior.

## Development checks

```powershell
cd backend
.venv\Scripts\python -m pytest -q

cd ..\frontend
npm run build

cd ..\agent\LocalRun.Agent
dotnet build -c Release
```

## Current limitations

- Kernel ETW capture requires Administrator privileges.
- ETW payload availability and event naming can vary between Windows builds.
- Executable hashing is best-effort and requires the file to remain readable.
- Service deletion and scheduled-task events depend on the relevant Windows logs being emitted and enabled.
- Network telemetry records connection metadata, not packet contents.
- A restarted agent creates a new session; it does not yet automatically resume an older spool.

## Dependencies and licenses

No third-party source is copied into this repository. Runtime dependencies are consumed as packages or optional subprocesses: FastAPI (MIT), Uvicorn (BSD-3-Clause), SQLAlchemy (MIT), Pydantic (MIT), python-evtx (Apache-2.0), python-multipart (Apache-2.0), Microsoft.Diagnostics.Tracing.TraceEvent (MIT), System.Diagnostics.EventLog (MIT), React (MIT), Vite (MIT), TypeScript (Apache-2.0), and lucide-react (ISC). Wireshark/tshark is used only by the optional PCAP adapter and is GPL-2.0-or-later.
