# Claude Prompt: interactive Windows sandbox for LocalRun

Give this file to a Claude session running **on the lab PC**. It turns LocalRun from
"import or stream telemetry" into "submit a file, watch it in a VM, get a report".

---

You are working on LocalRun (FastAPI + SQLite, React, C#/.NET 8 ETW agent). Read
`README.md` and `docs/anyrun-parity-prompt.md` first; the false-positive policy there
still applies. The host is a Linux PC (Ryzen 7 5700, 24 GB RAM). Build the feature
below in small commits on a branch, running tests after each stage. Work through the
stages in order and stop at every **ASK** line.

## Goal

1. The user submits a file or URL shortcut in the dashboard.
2. LocalRun reverts a Windows VM to a clean snapshot and boots it.
3. The guest starts the agent, then opens the sample.
4. The user watches and controls the desktop live in the dashboard, next to the
   process tree, with a countdown and "Add 60 s" / "Stop" buttons.
5. LocalRun stops capture, destroys the VM state, and shows the report.

## Rules that are never relaxed

- A sample never executes on the host. Never open, preview, unpack, or make it
  executable there. Store it as `<sha256>.bin`, mode 0600, outside the repository, in a
  directory excluded from Git.
- The VM has no internet, no LAN, no shared folder, no clipboard, no drag and drop, no
  USB passthrough, no SPICE agent, and no personal accounts.
- The only permitted flow is guest `10.10.10.2` to host `10.10.10.1` TCP 8000, limited
  to `/api/agent/*` with a token generated per run.
- Submission stays disabled until the isolation self-test (stage 2) has passed for the
  current boot of the host. A failed test aborts the run.
- Do not add an internet toggle, VM-detection hiding, or anything that disables Defender.
- Develop and test only with benign programs. Do not download malware. Do not commit
  samples, Windows files, ISOs, disk images, product keys, or tokens.
- The backend must not run as root. Use the user's libvirt access; for the few
  privileged steps write a short script, show it, and let the user run it.

## Stage 0: check the machine (read only)

Report: `/dev/kvm`, `svm` in `/proc/cpuinfo`, free RAM and disk (need about 80 GB),
distribution and package manager, whether `qemu`, `libvirt`, `virt-install`, `swtpm`,
OVMF/edk2, `xorriso`, `nftables`, and the .NET 8 SDK are present.
**ASK** before installing packages or changing services, groups, or the firewall. If
SVM is off, explain which BIOS setting to enable.

## Stage 1: Windows image

- **ASK** the user to download a Windows 10/11 Enterprise *evaluation* ISO from
  Microsoft's Evaluation Center and give its path. Do not fetch it from anywhere else.
- Leave the Windows ISO unmodified. Create a second ISO, `localrun-guest.iso`, holding
  `autounattend.xml`, the published agent, the VirtIO drivers if used, and the guest
  runner. Windows Setup reads `autounattend.xml` from any attached disc, so the result is
  the same as building the agent into the ISO and it survives Windows updates.
- Unattended setup: local user `labuser`, automatic logon, no Microsoft account, static
  IP `10.10.10.2/24`, no gateway, no DNS. Leave Defender on.
- Cross-publish the agent from Linux with `-r win-x64 --self-contained true
  -p:EnableWindowsTargeting=true`. If that fails, build it once inside the guest.
- Libvirt domain: q35, OVMF, swtpm for Windows 11, 4 vCPU, 6 GB RAM, 60 GB qcow2,
  VNC on `127.0.0.1` only.
- After setup, shut down and keep the disk as a read-only base image. Every run uses a
  new qcow2 overlay that is deleted afterwards. The base image is never booted again
  except by an explicit "update image" command.

Provide `sandbox/build-image.sh` so this can be repeated.

## Stage 2: network and isolation self-test

- An isolated libvirt network (no `<forward>`), bridge address `10.10.10.1/24`, no DHCP,
  no DNS. Such a network still lets the guest reach every service on the host, so add
  nftables rules that accept only TCP 8000 from `10.10.10.2` on that bridge, drop the
  rest of its input, and drop all of its forwarding (IPv4 and IPv6).
- Self-test, run from inside the guest before each analysis: the agent endpoint answers;
  `1.1.1.1:443`, the LAN gateway, host ports 22 and 5173, DNS, and IPv6 all fail; and
  `GET /api/analyses` returns 403. Save the result as lab context and show it.

## Stage 3: guest runner

A small C# program `LocalRun.Runner`, started at logon with the agent. The per-run sample
arrives on a read-only ISO attached by the host, with a `run.json` (session id, token,
endpoint, original file name, duration).

- Refuse to start unless it finds that disc **and** detects it is inside the LocalRun VM
  (marker file from the image plus matching SMBIOS serial). It must be impossible to
  run a sample by starting the runner on a normal PC.
- Order: start the agent, wait until the session is confirmed, copy the sample to
  `Downloads` under its original name, open it as `labuser` with ShellExecute, and report
  its PID so the backend sets it as the root process.
- Allowlisted types: exe, msi, bat, cmd, ps1, js, vbs, lnk, docx, xlsx, pdf, zip.

## Stage 4: backend

- `sandbox/` package behind a `VmController` interface with a libvirt implementation and
  a fake one for tests.
- A run state machine: `queued, preparing, testing_isolation, running, collecting,
  finished, failed, cancelled`. One run at a time. On crash or restart, destroy leftover
  VMs and overlays. Hard time limit 10 minutes.
- `POST /api/runs` (upload, max 200 MB, hash while streaming), `GET /api/runs/{id}`,
  `POST .../extend`, `POST .../stop`. Keep them host-only through the existing
  `restrict_remote_clients` middleware, and also reject cross-site requests by checking
  `Origin`/`Host`, because these endpoints start programs.
- A WebSocket to VNC proxy for the active run only. HTTP middleware does not cover
  WebSockets, so check the client address and `Origin` there separately.
- Take a screenshot every 2 seconds, keep changed frames, and attach them to the timeline.

## Stage 5: interface

- "New analysis" button: drop a file, choose 60/120/300 s, see the isolation status.
- Live page: noVNC desktop on the left, live process tree and newest signatures on the
  right, countdown on top. When finished it becomes the normal investigation view.
- Follow the current design. Recording view must also blur the desktop on demand and
  mask values through `frontend/src/recording.ts`.

## Stage 6: optional

A fake-services mode (local DNS answering `10.10.10.1`, plain HTTP 200 responses) so
samples reveal the hosts they contact without reaching them. It needs its own narrowly
opened ports and its own self-test.

## Done when

- `pytest`, `npm run build`, and the agent tests pass, with new tests for the state
  machine, cleanup after a crash, `Origin` checks, and the refused-runner case.
- An idle five-minute run gives verdict 0.
- A benign test program that writes a file to AppData, creates its own Run key, and
  connects to `10.10.10.1:8000` appears correctly in the tree and timeline.
- After every run no overlay, sample ISO, or VM process remains.
- The README explains setup, limits, and removal.
