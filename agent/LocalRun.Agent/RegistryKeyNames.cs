using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace LocalRun.Agent;

/// <summary>
/// Kernel ETW names a key only when it is opened. A write or delete carries nothing but the
/// number of the opened key, and a create carries a name relative to one. This remembers the
/// names, so that a written value can be reported with its full path.
/// </summary>
internal sealed class RegistryKeyNames
{
    private static readonly Regex NumberedControlSet = new(
        @"^(\\REGISTRY\\MACHINE\\SYSTEM\\)ControlSet\d{3}(?=\\|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private readonly ConcurrentDictionary<ulong, string> names = new();

    public void Learn(ulong key, string? name)
    {
        if (key != 0 && !string.IsNullOrWhiteSpace(name)) names[key] = Canonical(name);
    }

    /// <summary>For the list of keys that were already open: a newer name wins.</summary>
    public void LearnOlder(ulong key, string? name)
    {
        if (key != 0 && !string.IsNullOrWhiteSpace(name)) names.TryAdd(key, Canonical(name));
    }

    public void Forget(ulong key) => names.TryRemove(key, out _);

    /// <summary>The full path when it is known, otherwise whatever the event said, or null.</summary>
    public string? Resolve(ulong key, string? name)
    {
        name = name?.TrimEnd('\\');
        if (name is ['\\', ..]) return Canonical(name);
        if (key == 0 || !names.TryGetValue(key, out var parent)) return string.IsNullOrWhiteSpace(name) ? null : name;
        return string.IsNullOrWhiteSpace(name) ? parent : $"{parent}\\{name}";
    }

    /// <summary>The kernel says ControlSet001 where every tool and rule says CurrentControlSet.</summary>
    internal static string Canonical(string name) => NumberedControlSet.Replace(name.TrimEnd('\\'), "$1CurrentControlSet");
}

/// <summary>Drops exact repeats: services rewrite the same value many times a second.</summary>
internal sealed class RepeatFilter(TimeSpan window)
{
    private const int Limit = 20_000;
    private readonly ConcurrentDictionary<(int, string), DateTimeOffset> seen = new();

    public bool IsRepeat(int process, string what, DateTimeOffset at)
    {
        var key = (process, what.ToUpperInvariant());
        if (seen.TryGetValue(key, out var last) && at - last < window && at >= last) return true;
        if (seen.Count > Limit) seen.Clear();
        seen[key] = at;
        return false;
    }
}
