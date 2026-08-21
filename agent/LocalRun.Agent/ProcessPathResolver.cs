using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace LocalRun.Agent;

/// <summary>
/// Resolves the full Win32 image path for a running process.
///
/// Kernel ETW reports only an image file name on several Windows builds, and
/// sometimes an NT device path. Without a directory the backend cannot tell a
/// genuine C:\Windows\System32\svchost.exe from a dropped copy, so the agent
/// resolves the real path while the process is still alive. Read-only: it opens
/// a query-limited handle and never modifies the target.
/// </summary>
internal static class ProcessPathResolver
{
    private const int ProcessQueryLimitedInformation = 0x1000;
    private static readonly ConcurrentDictionary<int, string> Cache = new();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, int flags, StringBuilder buffer, ref int size);

    /// <summary>True when ETW gave us something we cannot trust as a location.</summary>
    internal static bool NeedsResolution(string? path) =>
        string.IsNullOrWhiteSpace(path)
        || !Path.IsPathRooted(path)
        || path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase);

    /// <summary>Full image path, or null when the process already exited or access was denied.</summary>
    internal static string? Resolve(int processId)
    {
        if (processId <= 4) return null;
        if (Cache.TryGetValue(processId, out var cached)) return cached.Length == 0 ? null : cached;

        var resolved = Query(processId) ?? ViaManagedProcess(processId);
        if (Cache.Count < 8192) Cache[processId] = resolved ?? string.Empty;
        return resolved;
    }

    private static string? Query(int processId)
    {
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, processId);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var size = 32768;
            var buffer = new StringBuilder(size);
            return QueryFullProcessImageNameW(handle, 0, buffer, ref size) && size > 0
                ? buffer.ToString(0, size)
                : null;
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"Ignored image path query failure for {processId}: {exception.Message}");
            return null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private static string? ViaManagedProcess(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            var path = process.MainModule?.FileName;
            return string.IsNullOrWhiteSpace(path) ? null : path;
        }
        catch (Exception exception)
        {
            // Exited, protected, or cross-bitness process. Missing path stays missing.
            Debug.WriteLine($"Ignored managed image path lookup for {processId}: {exception.Message}");
            return null;
        }
    }

    internal static void Forget(int processId) => Cache.TryRemove(processId, out _);
}
