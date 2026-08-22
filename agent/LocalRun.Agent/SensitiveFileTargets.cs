namespace LocalRun.Agent;

/// <summary>
/// Filenames that back a browser's saved credential/cookie store. An OPEN_EXISTING
/// access to one of these by a non-owning process is a strong credential-theft signal;
/// matched on filename only since ETW does not always resolve a full directory.
/// </summary>
internal static class SensitiveFileTargets
{
    public static readonly string[] Names =
    {
        "login data", "login data for account", "cookies", "local state",
        "web data", "key4.db", "logins.json", "key3.db", "signons.sqlite",
    };

    public static bool IsSensitive(string? path) =>
        !string.IsNullOrEmpty(path)
        && Names.Contains(Path.GetFileName(path), StringComparer.OrdinalIgnoreCase);
}
