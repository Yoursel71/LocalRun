using System.Collections.Concurrent;

namespace LocalRun.Agent;

/// <summary>
/// A write names its file only by the address of the open file, and the trace library looks up
/// the last name it saw there. After a failed open or a close that address belongs to nobody;
/// Windows may use it for a file whose name was never reported. Such a write would be blamed
/// on the old name, for example on a DLL that a program looked for and did not find. An event
/// without a known file is dropped; one with a wrong file would be false evidence.
/// </summary>
internal sealed class StaleFileNames(int capacity = 200_000)
{
    private readonly ConcurrentDictionary<ulong, ulong> opening = new();
    private readonly ConcurrentDictionary<ulong, byte> stale = new();

    public void Opening(ulong request, ulong file)
    {
        stale.TryRemove(file, out _);
        if (opening.Count >= capacity) opening.Clear();
        opening[request] = file;
    }

    public void Ended(ulong request, int status)
    {
        if (opening.TryRemove(request, out var file) && status < 0) Closed(file);
    }

    public void Closed(ulong file)
    {
        if (stale.Count >= capacity) stale.Clear();
        stale[file] = 0;
    }

    public bool IsStale(ulong file) => stale.ContainsKey(file);
}
