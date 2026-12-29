using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;

namespace LocalRun.Agent;

/// <summary>
/// The runner that placed and opened the sample is not part of what the sample did. Only a
/// runner that was already working when capture began, from the agent's own folder, is left
/// out. A program that merely uses the name is recorded like any other.
/// </summary>
internal sealed class SandboxRunner
{
    private const string Name = "LocalRun.Runner";
    private readonly ConcurrentDictionary<int, byte> processes = new();

    public SandboxRunner(IEnumerable<(int Pid, string? Path)> running, string agentFolder)
    {
        var expected = Path.Combine(agentFolder, Name + ".exe");
        foreach (var (pid, path) in running)
            if (string.Equals(path, expected, StringComparison.OrdinalIgnoreCase)) processes[pid] = 0;
    }

    public static SandboxRunner Find()
    {
        var found = Process.GetProcessesByName(Name);
        try { return new SandboxRunner([.. found.Select(process => (process.Id, ImagePath(process)))], AppContext.BaseDirectory); }
        finally { foreach (var process in found) process.Dispose(); }
    }

    public bool Is(int pid) => processes.ContainsKey(pid);
    public void Ended(int pid) => processes.TryRemove(pid, out _);

    private static string? ImagePath(Process process)
    {
        try { return process.MainModule?.FileName; }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException) { return null; }
    }
}
