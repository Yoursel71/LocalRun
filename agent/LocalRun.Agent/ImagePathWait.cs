using System.Collections.Concurrent;

namespace LocalRun.Agent;

/// <summary>
/// A process start names only the file, and a program that ends within milliseconds is gone
/// before its folder can be asked for. The kernel reports the loaded main image right after
/// the start, with its full path, so such a start waits briefly for it. The command line is
/// not used: the program that starts another one can write anything there.
/// </summary>
internal sealed class ImagePathWait(TimeSpan patience)
{
    private readonly ConcurrentDictionary<int, TelemetryEvent> waiting = new();

    /// <summary>Returns an earlier start of the same number that never got its path.</summary>
    public TelemetryEvent? Hold(int pid, TelemetryEvent start)
    {
        var earlier = Release(pid);
        waiting[pid] = start;
        return earlier;
    }

    public TelemetryEvent? ImageLoaded(int pid, string path)
    {
        if (!waiting.TryGetValue(pid, out var start) || path is not [_, ':', '\\', ..] || !FileName(path).Equals(start.ProcessName, StringComparison.OrdinalIgnoreCase)) return null;
        if (!waiting.TryRemove(pid, out start)) return null;
        return start with { Path = path, Metadata = new(start.Metadata) { ["path_resolved"] = true, ["path_source"] = "main image" } };
    }

    public TelemetryEvent? Release(int pid) => waiting.TryRemove(pid, out var start) ? start : null;

    public IEnumerable<TelemetryEvent> Overdue(DateTimeOffset now)
    {
        foreach (var (pid, start) in waiting)
            if (now - start.Timestamp > patience && Release(pid) is { } late) yield return late;
    }

    private static string FileName(string path) => path[(path.LastIndexOf('\\') + 1)..];
}
