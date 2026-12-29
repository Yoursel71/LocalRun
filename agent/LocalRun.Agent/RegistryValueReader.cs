using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace LocalRun.Agent;

/// <summary>
/// Kernel ETW reports that a registry value was written but not what was written. For the
/// few values where on and off mean opposite things, read the value back right after the
/// write. A later write can win that race, so the metadata marks the data as read back.
/// </summary>
internal static class RegistryValueReader
{
    private const int MaxLength = 1024;
    private static readonly Regex Watched = new(
        @"\\currentversion\\run(?:once)?$|\\policies\\explorer\\run$|\\windows defender(?:\\|$)|\\firewallpolicy\\\w+profile$" +
        @"|\\winlogon(?:\\specialaccounts\\userlist)?$|\\image file execution options\\[^\\]+$|\\shell\\(?:open|runas)\\command$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static bool IsWatched(string key, string? valueName) =>
        Watched.IsMatch(key.TrimEnd('\\'))
        || (key.Contains(@"\Services\", StringComparison.OrdinalIgnoreCase) && valueName is not null
            && (valueName.Equals("ImagePath", StringComparison.OrdinalIgnoreCase) || valueName.Equals("ServiceDll", StringComparison.OrdinalIgnoreCase)));

    /// <summary>Splits a kernel key path into a hive and subkey, or null when it is relative.</summary>
    public static (RegistryHive Hive, string SubKey)? Locate(string key)
    {
        const string machine = @"\REGISTRY\MACHINE\", user = @"\REGISTRY\USER\";
        if (key.StartsWith(machine, StringComparison.OrdinalIgnoreCase)) return (RegistryHive.LocalMachine, key[machine.Length..]);
        if (key.StartsWith(user, StringComparison.OrdinalIgnoreCase)) return (RegistryHive.Users, key[user.Length..]);
        return null;
    }

    public static string? Format(object? value)
    {
        var text = value switch
        {
            int number => $"0x{number:x8}",
            long number => $"0x{number:x16}",
            string item => item,
            string[] items => string.Join(" | ", items),
            _ => null,
        };
        return text is { Length: > MaxLength } ? text[..MaxLength] : text;
    }

    public static string? TryRead(string key, string? valueName)
    {
        if (!IsWatched(key, valueName) || Locate(key) is not { } location) return null;
        try
        {
            using var hive = RegistryKey.OpenBaseKey(location.Hive, RegistryView.Registry64);
            using var opened = hive.OpenSubKey(location.SubKey);
            return Format(opened?.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException) { return null; }
    }
}
