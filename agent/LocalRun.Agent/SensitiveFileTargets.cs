using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace LocalRun.Agent;

/// <summary>
/// Existing files whose opening is worth reporting: browser credential stores, app
/// sign-in files, crypto wallets, and the Windows password hives. Browser stores match
/// on filename only since ETW does not always resolve a full directory. The backend
/// decides whether the process that opened a file owns it.
/// </summary>
internal static class SensitiveFileTargets
{
    public static readonly string[] Names =
    {
        "login data", "login data for account", "cookies", "local state",
        "web data", "key4.db", "logins.json", "key3.db", "signons.sqlite",
    };

    // Keep in step with backend/localrun/detection/private_stores.py.
    private static readonly Regex PrivateStore = new(
        @"\\discord(?:canary|ptb)?\\(?:local storage\\leveldb|session storage)\\" +
        @"|\\telegram desktop\\tdata\\|\\tdata\\key_datas?$" +
        @"|\\steam\\(?:config\\(?:loginusers|config)\.vdf|local\.vdf|ssfn\d+)$" +
        @"|\\exodus\\exodus\.wallet\\|\\electrum[^\\]*\\wallets\\|\\ethereum\\keystore\\|\\atomic\\local storage\\leveldb\\|\\coinomi\\coinomi\\wallets\\" +
        @"|\\(?:bitcoin|litecoin|dogecoin|dash|dashcore)\\(?:.*\\)?wallet\.dat$" +
        @"|\\local extension settings\\(?:nkbihfbeogaeaoehlefnkodbefgpgknn|ejbalbakoplchlghecdalmeeeajnimhm|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|ibnejdfjmmkpcnlpebklmnkoeoihofec|fhbohimaelbohpjbbldcngcnapndodjp)\\" +
        @"|\\system32\\config\\(?:regback\\)?(?:sam|security|system)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static bool IsSensitive(string? path) =>
        !string.IsNullOrEmpty(path)
        && (Names.Contains(FileName(path), StringComparer.OrdinalIgnoreCase) || PrivateStore.IsMatch(path.Replace('/', '\\')));

    // Path.GetFileName follows the build machine's separator; these are always Windows paths.
    private static string FileName(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];
}

/// <summary>
/// Apps reopen their own databases constantly. One report per process and file is enough evidence.
/// </summary>
internal sealed class OncePerProcess
{
    private const int Limit = 20_000;
    private readonly ConcurrentDictionary<(int Pid, string Path), byte> seen = new();

    public bool First(int pid, string path)
    {
        if (seen.Count >= Limit) seen.Clear(); // repeats are harmless, unbounded memory is not
        return seen.TryAdd((pid, path.ToLowerInvariant()), 0);
    }

    public void Forget(int pid)
    {
        foreach (var key in seen.Keys) if (key.Pid == pid) seen.TryRemove(key, out _);
    }
}
