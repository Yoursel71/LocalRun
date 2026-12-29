using System.Collections.Concurrent;

namespace LocalRun.Agent;

/// <summary>
/// Tells a thread that one process created inside another from ordinary process startup.
/// Windows reports the first thread of every new process as created by its parent, so
/// that one thread is not evidence of anything.
/// </summary>
internal sealed class RemoteThreadFilter
{
    private readonly ConcurrentDictionary<int, byte> awaitingFirstThread = new();

    public void ProcessStarted(int pid) => awaitingFirstThread[pid] = 0;
    public void ProcessEnded(int pid) => awaitingFirstThread.TryRemove(pid, out _);

    public bool IsRemote(int targetPid, int creatorPid)
    {
        var first = awaitingFirstThread.TryRemove(targetPid, out _);
        // PID 0 and 4 are the kernel, which creates threads for everyone.
        return !first && targetPid > 4 && creatorPid > 4 && creatorPid != targetPid;
    }
}

/// <summary>Reads of LSASS memory, the usual first step of stealing Windows sign-in secrets.</summary>
internal static class LsassAccess
{
    private const long ProcessVmRead = 0x0010;

    public static bool IsMemoryRead(int targetPid, int? lsassPid, int sourcePid, long desiredAccess, long returnCode) =>
        lsassPid is { } lsass && targetPid == lsass && sourcePid != lsass && sourcePid > 4
        && returnCode == 0 && (desiredAccess & ProcessVmRead) != 0;
}
