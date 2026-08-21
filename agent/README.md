# LocalRun Windows guest agent

The agent is a defensive collector only. It never launches a sample. Run it as Administrator in the isolated Windows analysis VM, start the sample through your existing lab procedure, then press `Ctrl+C` to stop capture.

```powershell
dotnet publish .\LocalRun.Agent\LocalRun.Agent.csproj -c Release -r win-x64 --self-contained false
.\LocalRun.Agent\bin\Release\net8.0-windows\win-x64\publish\LocalRun.Agent.exe --endpoint http://HOST:8000 --name "case-001"
```

Options are listed with `LocalRun.Agent.exe --help`. `--endpoint off` retains an NDJSON export without attempting backend delivery. The default export root is `%ProgramData%\LocalRun\captures`.
