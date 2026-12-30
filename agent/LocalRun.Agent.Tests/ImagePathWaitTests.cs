using LocalRun.Agent;
using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class ImagePathWaitTests
{
    private static readonly DateTimeOffset Start = DateTimeOffset.UnixEpoch;
    private static TelemetryEvent Process(string name) => new() { Timestamp = Start, Category = "process", Action = "create", ProcessId = 7, ProcessName = name, Path = name };

    [Fact]
    public void AShortLivedProgramGetsItsPathFromItsMainImage()
    {
        var wait = new ImagePathWait(TimeSpan.FromSeconds(2));
        Assert.Null(wait.Hold(7, Process("Drop.exe")));
        Assert.Null(wait.ImageLoaded(7, @"C:\Windows\System32\ntdll.dll"));
        Assert.Null(wait.ImageLoaded(8, @"C:\Temp\drop.exe"));
        Assert.Null(wait.ImageLoaded(7, @"\Device\HarddiskVolume9\drop.exe"));
        var complete = wait.ImageLoaded(7, @"C:\Users\lab\AppData\Local\Temp\DROP.EXE");
        Assert.Equal(@"C:\Users\lab\AppData\Local\Temp\DROP.EXE", complete?.Path);
        Assert.Equal(Start, complete?.Timestamp);
        Assert.Null(wait.ImageLoaded(7, @"C:\Users\lab\AppData\Local\Temp\DROP.EXE"));
    }

    [Fact]
    public void NoStartIsLostWhenThePathNeverComes()
    {
        var wait = new ImagePathWait(TimeSpan.FromSeconds(2));
        wait.Hold(7, Process("a.exe"));
        Assert.Empty(wait.Overdue(Start.AddSeconds(1)));
        Assert.Equal("a.exe", wait.Hold(7, Process("b.exe"))?.ProcessName);
        Assert.Equal("b.exe", Assert.Single(wait.Overdue(Start.AddSeconds(3))).ProcessName);
        Assert.Empty(wait.Overdue(DateTimeOffset.MaxValue));
        wait.Hold(9, Process("c.exe"));
        Assert.Equal("c.exe", wait.Release(9)?.ProcessName);
    }
}
