# LocalRun

Local-only viewer for logs exported from an isolated Windows analysis VM. It does not execute samples.

Repository: `yoursel71/LocalRun`

## Run

```powershell
cd backend
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
.venv\Scripts\python -m localrun.seed
.venv\Scripts\uvicorn localrun.main:app --reload --port 8000
```

In another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. API docs are at `http://localhost:8000/docs`.

Import Sysmon `.evtx`, Procmon/Autoruns `.csv`, Regshot/FakeNet-NG `.txt`/`.log`, or `.pcap`/`.pcapng` from the dashboard. PCAP import requires Wireshark `tshark` on `PATH` (or `TSHARK_PATH`).

Optionally import `samples/lab-context-benign.json` from the Lab posture card. This is analyst-provided metadata only: LocalRun does not probe guests, detect sandboxes for samples, or implement VM-evasion behavior.

## Dependencies and licenses

No third-party source is copied into this repository. Runtime dependencies are used as packages or subprocesses: FastAPI (MIT), Uvicorn (BSD-3-Clause), SQLAlchemy (MIT), Pydantic (MIT), python-evtx (Apache-2.0), python-multipart (Apache-2.0), React (MIT), Vite (MIT), TypeScript (Apache-2.0), and lucide-react (ISC). Wireshark/tshark is invoked as an optional external program and is GPL-2.0-or-later.
