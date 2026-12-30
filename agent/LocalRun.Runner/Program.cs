using System.Diagnostics;

namespace LocalRun.Runner;

/// <summary>
/// Started twice at logon inside the image. "capture" runs elevated and only starts the
/// agent. "open" runs as the ordinary user, tests the isolation, and opens the sample, so
/// the sample never inherits administrator rights from LocalRun.
/// </summary>
internal static class Program
{
    private static readonly TimeSpan Poll = TimeSpan.FromSeconds(1);

    public static async Task<int> Main(string[] args)
    {
        // Before anything else, and with no option to skip it.
        var found = GuestGate.Look();
        if (GuestGate.Refusal(found) is { } reason)
        {
            Console.Error.WriteLine($"Refused: {reason}");
            return 2;
        }
        RunManifest manifest;
        try { manifest = RunManifest.Parse(File.ReadAllText(Path.Combine(found.RunDiscs[0], "run.json"))); }
        catch (Exception exception) { Console.Error.WriteLine($"Refused: {exception.Message}"); return 2; }

        using var host = new HostClient(manifest);
        try
        {
            switch (args.FirstOrDefault())
            {
                case "capture": await CaptureAsync(manifest, host); return 0;
                case "open": await OpenAsync(manifest, host, Path.Combine(found.RunDiscs[0], "sample.bin")); return 0;
                default: Console.Error.WriteLine("Use: capture | open"); return 2;
            }
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine(exception.Message);
            try { await host.ReportFailedAsync(exception.Message); } catch (Exception) { }
            return 1;
        }
    }

    private static async Task CaptureAsync(RunManifest manifest, HostClient host)
    {
        if (!manifest.IsAnalysis) return;
        await WaitAsync(host, state => state.Capture);
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "LocalRun.Agent.exe")) { UseShellExecute = false, RedirectStandardInput = true, CreateNoWindow = true };
        foreach (var argument in new[] { "--endpoint", manifest.Endpoint, "--session", manifest.SessionId, "--stop-on-stdin" }) start.ArgumentList.Add(argument);
        start.Environment["LOCALRUN_AGENT_TOKEN"] = manifest.Token; // not visible in the process list
        using var agent = Process.Start(start) ?? throw new InvalidOperationException("The agent did not start.");
        while (!(await StateOrStopAsync(host)).Stop)
        {
            if (agent.HasExited) throw new InvalidOperationException($"The agent stopped early (code {agent.ExitCode}).");
            await Task.Delay(Poll);
        }
        agent.StandardInput.Close();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try { await agent.WaitForExitAsync(limit.Token); } catch (OperationCanceledException) { }
        await host.ReportFinishedAsync();
    }

    private static async Task OpenAsync(RunManifest manifest, HostClient host, string source)
    {
        await ReachHostAsync(host);
        await host.ReportIsolationAsync(await IsolationProbe.RunAsync(new Uri(manifest.Endpoint), manifest.LanGateway));
        if (!manifest.IsAnalysis) return;
        // Allowed only after the self-test passed and the agent's session arrived.
        await WaitAsync(host, state => state.Launch);
        var content = await File.ReadAllBytesAsync(source);
        if (!RunManifest.Matches(content, manifest.Sha256)) throw new InvalidDataException("The file on the disc is not the one that was submitted.");
        var target = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", manifest.SafeFileName());
        await File.WriteAllBytesAsync(target, content);
        using var opened = Process.Start(OpenCommand(target));
        int? pid = null;
        try { pid = opened?.Id; } catch (InvalidOperationException) { } // handed to a program that was already open
        await host.ReportLaunchedAsync(pid);
    }

    /// <summary>What a double-click does, except .ps1, which Windows would only show in an editor.</summary>
    internal static ProcessStartInfo OpenCommand(string path)
    {
        if (path.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase))
        {
            var shell = new ProcessStartInfo("powershell.exe") { UseShellExecute = true };
            foreach (var argument in new[] { "-ExecutionPolicy", "Bypass", "-File", path }) shell.ArgumentList.Add(argument);
            return shell;
        }
        return new ProcessStartInfo(path) { UseShellExecute = true, WorkingDirectory = path[..path.LastIndexOf('\\')] };
    }

    private static async Task ReachHostAsync(HostClient host)
    {
        for (var attempt = 0; ; attempt++)
        {
            try { await host.StateAsync(); return; }
            catch (Exception exception) when (attempt < 60 && (exception is HttpRequestException or TaskCanceledException)) { await Task.Delay(Poll); }
        }
    }

    private static async Task WaitAsync(HostClient host, Func<HostState, bool> ready)
    {
        await ReachHostAsync(host);
        while (true)
        {
            var state = await StateOrStopAsync(host);
            if (state.Stop) throw new OperationCanceledException("LocalRun ended the run.");
            if (ready(state)) return;
            await Task.Delay(Poll);
        }
    }

    /// <summary>A busy guest may miss one answer; several in a row mean the run is over.</summary>
    private static async Task<HostState> StateOrStopAsync(HostClient host)
    {
        for (var attempt = 0; attempt < 5; attempt++)
        {
            try { return await host.StateAsync(); }
            catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException) { await Task.Delay(Poll); }
        }
        return new(false, false, true);
    }
}
