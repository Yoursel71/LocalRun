# LocalRun Windows guest agent

The agent is a defensive collector only. It never launches a sample. Run it as Administrator in the isolated Windows analysis VM, start the sample through your existing lab procedure, then press `Ctrl+C` to stop capture.

```powershell
dotnet publish .\LocalRun.Agent\LocalRun.Agent.csproj -c Release -r win-x64 --self-contained false
.\LocalRun.Agent\bin\Release\net8.0-windows\win-x64\publish\LocalRun.Agent.exe --endpoint http://HOST:8000 --name "case-001"
```

Options are listed with `LocalRun.Agent.exe --help`. `--endpoint off` retains an NDJSON export without attempting backend delivery. The default export root is `%ProgramData%\LocalRun\captures`.

## Process injection: what the agent sees

Two ordinary ETW sources, available to any administrator, are used natively:

- Kernel thread events name the process that created each thread. A thread created in another process is reported, except the first thread of a new process, which its parent always creates.
- `Microsoft-Windows-Kernel-Audit-API-Calls` reports `OpenProcess`. Only successful opens of `lsass.exe` with memory-read access are kept. Microsoft does not document this provider, so a Windows update may change it.

Remote thread events were seen on a real Windows 11 (build 26300). An actual injection and an LSASS memory read were not tried there.

Memory writes, thread hijacking, and hollowing need the `Microsoft-Windows-Threat-Intelligence` provider, which Windows gates to processes holding a Microsoft-signed ELAM ("Antimalware" Protected-Process-Light) relationship. This project does not implement or document a way around that gate; the same techniques used to bypass it are what real malware uses to blind EDR.

## Registry data and Windows logs

Kernel ETW reports that a value was written, not what was written. For startup, Defender, firewall, UAC, and service values the agent reads the value back right after the write and marks it `data_read_back`. The agent also follows the Security, System, Defender, and WMI-Activity logs for the few records listed in `WindowsLogMapper.cs`. Those records do not name the responsible process.

## Optional: more injection visibility via Sysmon

Sysmon already holds that relationship and republishes what it sees through its own ordinary `Microsoft-Windows-Sysmon` ETW provider, which any admin process can read without special protection. If you install Sysmon in the analysis VM, export its log after capture and import the `.evtx` into LocalRun -- event IDs 8 (`CreateRemoteThread`), 10 (`ProcessAccess`), and 25 (`ProcessTampering`) are parsed into an `injection` telemetry category and feed the `SYSMON_REMOTE_THREAD` / `SYSMON_PROCESS_ACCESS_SENSITIVE` rules. This is optional, additive, and not part of native agent capture.

A minimal Sysmon config for this purpose only needs process create, image load, `CreateRemoteThread`, and `ProcessAccess`:

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
    <ImageLoad onmatch="exclude" />
    <CreateRemoteThread onmatch="exclude" />
    <ProcessAccess onmatch="exclude">
      <!-- Real-time AV/EDR scanning opens handles to every process constantly;
           without this, ProcessAccess volume swamps a short sandbox capture. -->
      <SourceImage condition="end with">MsMpEng.exe</SourceImage>
      <SourceImage condition="end with">NisSrv.exe</SourceImage>
      <SourceImage condition="end with">MsSense.exe</SourceImage>
    </ProcessAccess>
  </EventFiltering>
</Sysmon>
```

`sysmon64.exe -accepteula -i config.xml`, then after capture: `wevtutil epl Microsoft-Windows-Sysmon/Operational sysmon.evtx`.
