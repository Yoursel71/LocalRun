using System.Reflection;
using System.Security.Principal;
using System.Text.Json;

namespace LocalRun.Agent;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Contains("--help") || args.Contains("-h")) { PrintHelp(); return 0; }
        var outputRoot = Option(args, "--output") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LocalRun", "captures");
        var endpointText = Option(args, "--endpoint") ?? Environment.GetEnvironmentVariable("LOCALRUN_ENDPOINT") ?? "http://192.168.56.1:8000/";
        var token = Option(args, "--token") ?? Environment.GetEnvironmentVariable("LOCALRUN_AGENT_TOKEN");
        var requestedSession = Option(args, "--session");
        if (requestedSession is not null && !Guid.TryParse(requestedSession, out _)) { Console.Error.WriteLine("--session must be a GUID."); return 2; }
        var sessionId = requestedSession ?? Guid.NewGuid().ToString();
        var sessionDirectory = Path.Combine(outputRoot, sessionId);
        Directory.CreateDirectory(sessionDirectory);
        var session = new SessionDescriptor(sessionId, Option(args, "--name") ?? $"Live capture · {Environment.MachineName}", Environment.MachineName, Version(), DateTimeOffset.UtcNow);
        File.WriteAllText(Path.Combine(sessionDirectory, "session.json"), JsonSerializer.Serialize(session, new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true }));

        using var cancellation = new CancellationTokenSource();
        Console.CancelKeyPress += (_, eventArgs) => { eventArgs.Cancel = true; cancellation.Cancel(); };
        // A supervising process stops the capture by closing this pipe. Unlike a file or a
        // console signal, nothing else in the guest can do that.
        if (args.Contains("--stop-on-stdin")) _ = Task.Run(async () => { while (await Console.In.ReadLineAsync() is not null) { } cancellation.Cancel(); });
        using var buffer = new DurableEventBuffer(sessionDirectory, sessionId);
        void Emit(TelemetryEvent item) => buffer.Append(item);

        BackendClient? backend = null;
        Task? sender = null;
        try
        {
            using var etw = new EtwCollector(Emit, cancellation.Token);
            using var eventLogs = new WindowsEventLogCollector(Emit);
            eventLogs.Start();
            etw.Start(sessionId);
            // The sandbox opens the sample as soon as it hears of the session, so nothing is
            // announced before every collector is running.
            if (!endpointText.Equals("off", StringComparison.OrdinalIgnoreCase))
            {
                backend = new BackendClient(new Uri(endpointText.EndsWith('/') ? endpointText : endpointText + "/"), token, session, buffer);
                sender = backend.PumpAsync(cancellation.Token);
            }
            Console.WriteLine($"LocalRun capture started. Session: {sessionId}");
            Console.WriteLine($"Export: {sessionDirectory}");
            Console.WriteLine(endpointText.Equals("off", StringComparison.OrdinalIgnoreCase) ? "Backend streaming disabled." : $"Backend: {endpointText}");
            Console.WriteLine("Press Ctrl+C to stop capture. The agent does not launch or execute samples.");
            try { await Task.Delay(Timeout.Infinite, cancellation.Token); } catch (OperationCanceledException) { }
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine(exception.Message);
            cancellation.Cancel();
            return 1;
        }
        finally
        {
            cancellation.Cancel();
            if (sender is not null) try { await sender; } catch (OperationCanceledException) { }
            if (backend is not null)
            {
                using var finalTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                try { await backend.StopSessionAsync(finalTimeout.Token); }
                catch (Exception exception) { Console.Error.WriteLine($"Final upload deferred; buffered export is intact: {exception.Message}"); }
                backend.Dispose();
            }
            Console.WriteLine("LocalRun capture stopped.");
        }
        return 0;
    }

    private static string? Option(string[] args, string name)
    {
        var index = Array.FindIndex(args, item => item.Equals(name, StringComparison.OrdinalIgnoreCase));
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }

    private static string Version() => Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.1.0";
    private static void PrintHelp() => Console.WriteLine("""
        LocalRun Windows guest telemetry agent

        Run from an elevated Administrator console:
          LocalRun.Agent.exe --endpoint http://HOST:8000 --token OPTIONAL --name "case name"

        Options:
          --endpoint URL|off   LocalRun backend, or 'off' for local NDJSON export only
          --output PATH        Capture spool/export root
          --token TOKEN        Must match backend LOCALRUN_AGENT_TOKEN when configured
          --name NAME          Analysis name shown in the dashboard
          --session GUID       Use this session identifier instead of a new one
          --stop-on-stdin      Stop when standard input is closed
        """);
}
