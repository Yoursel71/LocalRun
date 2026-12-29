using System.Collections.Concurrent;

namespace LocalRun.Agent;

/// <summary>
/// Windows gives the number of a process that ended to a new one, sometimes within seconds.
/// Reported as they are, both would become one process: a sample that exits at once would
/// turn into whatever took its number. Windows only uses multiples of four, so the second,
/// third, and fourth owner are reported as the number plus one, two, and three.
/// </summary>
internal sealed class ProcessNumbers
{
    private readonly ConcurrentDictionary<int, (int Earlier, bool Ended)> owners = new();

    public void Started(int pid) => owners.AddOrUpdate(pid, (0, false), (_, last) => (last.Ended ? Math.Min(last.Earlier + 1, 3) : last.Earlier, false));
    public void Ended(int pid) => owners.AddOrUpdate(pid, (0, true), (_, last) => (last.Earlier, true));
    public int Of(int pid) => pid > 4 && pid % 4 == 0 && owners.TryGetValue(pid, out var owner) ? pid + owner.Earlier : pid;
    public int? Of(int? pid) => pid is { } number ? Of(number) : null;
}
