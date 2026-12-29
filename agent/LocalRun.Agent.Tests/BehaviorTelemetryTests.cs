using LocalRun.Agent;
using Microsoft.Win32;
using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class BehaviorTelemetryTests
{
    [Theory]
    [InlineData(@"C:\Users\a\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb")]
    [InlineData(@"C:\Users\a\AppData\Roaming\Telegram Desktop\tdata\key_datas")]
    [InlineData(@"C:\Program Files (x86)\Steam\config\loginusers.vdf")]
    [InlineData(@"C:\Users\a\AppData\Roaming\Exodus\exodus.wallet\seed.seco")]
    [InlineData(@"D:\Bitcoin\wallets\main\wallet.dat")]
    [InlineData(@"\Device\HarddiskVolumeShadowCopy1\Windows\System32\config\SAM")]
    public void ReportsPrivateStores(string path) => Assert.True(SensitiveFileTargets.IsSensitive(path));

    [Theory]
    [InlineData(@"C:\Users\a\AppData\Roaming\discord\Cache\data_0")]
    [InlineData(@"C:\Program Files (x86)\Steam\steamapps\common\game\config.vdf")]
    [InlineData(@"C:\Windows\System32\config\SOFTWARE")]
    [InlineData(@"C:\Windows\System32\config\systemprofile\AppData\x.txt")]
    [InlineData(@"C:\Users\a\Documents\wallet.dat.txt")]
    public void IgnoresOrdinaryNeighbors(string path) => Assert.False(SensitiveFileTargets.IsSensitive(path));

    [Fact]
    public void RepeatedOpensAreReportedOncePerProcess()
    {
        var once = new OncePerProcess();
        Assert.True(once.First(10, @"C:\a"));
        Assert.False(once.First(10, @"C:\A"));
        Assert.True(once.First(11, @"C:\a"));
        once.Forget(10);
        Assert.True(once.First(10, @"C:\a"));
        Assert.False(once.First(11, @"C:\a"));
    }

    [Fact]
    public void FirstThreadOfANewProcessIsNotRemote()
    {
        var filter = new RemoteThreadFilter();
        filter.ProcessStarted(200);
        Assert.False(filter.IsRemote(200, 100)); // the parent creates it
        Assert.False(filter.IsRemote(200, 200));
        Assert.True(filter.IsRemote(200, 100));  // the parent comes back later
        Assert.True(filter.IsRemote(300, 100));  // already running when capture began
        Assert.False(filter.IsRemote(300, 4));
        Assert.False(filter.IsRemote(300, 0));
    }

    [Theory]
    [InlineData(612, 0x1410, 0, true)]
    [InlineData(612, 0x1000, 0, false)]          // query only: Task Manager and most tools
    [InlineData(612, 0x1410, 0xC0000022, false)] // access denied
    [InlineData(700, 0x1410, 0, false)]          // another process
    public void OnlySuccessfulLsassMemoryReadsCount(int target, long access, long result, bool expected) =>
        Assert.Equal(expected, LsassAccess.IsMemoryRead(target, 612, 1000, access, result));

    [Fact]
    public void UnknownLsassPidReportsNothing() => Assert.False(LsassAccess.IsMemoryRead(612, null, 1000, 0x1410, 0));

    [Fact]
    public void RegistryPathsAreSplitIntoHiveAndKey()
    {
        Assert.Equal((RegistryHive.LocalMachine, @"SOFTWARE\Policies"), RegistryValueReader.Locate(@"\REGISTRY\MACHINE\SOFTWARE\Policies"));
        Assert.Equal((RegistryHive.Users, @"S-1-5-21_Classes\x"), RegistryValueReader.Locate(@"\Registry\User\S-1-5-21_Classes\x"));
        Assert.Null(RegistryValueReader.Locate(@"Software\Relative"));
    }

    [Fact]
    public void RegistryDataIsReadOnlyForWatchedValues()
    {
        Assert.True(RegistryValueReader.IsWatched(@"\REGISTRY\MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"));
        Assert.True(RegistryValueReader.IsWatched(@"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\x", "ImagePath"));
        Assert.False(RegistryValueReader.IsWatched(@"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\x", "Start"));
        Assert.False(RegistryValueReader.IsWatched(@"\REGISTRY\USER\S-1-5-21\Software\Vendor", "Password"));
        Assert.Equal("0x00000001", RegistryValueReader.Format(1));
        Assert.Null(RegistryValueReader.Format(new byte[] { 1 }));
        Assert.Equal(1024, RegistryValueReader.Format(new string('a', 5000))!.Length);
    }

    private static TelemetryEvent? Map(int id, string body) => WindowsLogMapper.Map(
        $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>{id}</EventID></System>{body}</Event>", DateTimeOffset.UnixEpoch);

    [Fact]
    public void ClearedLogsAreNamed()
    {
        Assert.Equal("Security", Map(1102, "<UserData><LogFileCleared xmlns='x'><SubjectUserName>lab</SubjectUserName></LogFileCleared></UserData>")!.Path);
        var system = Map(104, "<UserData><LogFileCleared xmlns='x'><SubjectUserName>lab</SubjectUserName><Channel>Application</Channel></LogFileCleared></UserData>")!;
        Assert.Equal(("defense", "event_log_cleared", "Application"), (system.Category, system.Action, system.Path));
        Assert.Null(system.ProcessId);
    }

    [Fact]
    public void DefenderChangesReportOnlyExclusionsAndSwitchOffs()
    {
        var added = Map(5007, @"<EventData><Data Name='Old Value'></Data><Data Name='New Value'>HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\lab = 0x0</Data></EventData>")!;
        Assert.Equal(("defender_exclusion_added", @"C:\Users\lab"), (added.Action, added.Path));
        Assert.Null(Map(5007, @"<EventData><Data Name='Old Value'>HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\lab = 0x0</Data><Data Name='New Value'></Data></EventData>"));
        Assert.Null(Map(5007, @"<EventData><Data Name='New Value'>HKLM\SOFTWARE\Microsoft\Windows Defender\SpyNet\X = 0x1</Data></EventData>"));
        Assert.Equal("defender_disabled", Map(5001, "<EventData />")!.Action);
    }

    [Fact]
    public void AccountsAndWmiSubscriptions()
    {
        Assert.Equal("helper", Map(4720, "<EventData><Data Name='TargetUserName'>helper</Data><Data Name='SubjectUserName'>lab</Data></EventData>")!.Path);
        var wmi = Map(5861, "<UserData><Operation_ESStoConsumerBinding xmlns='x'><Namespace>//./root/subscription</Namespace><ESS>f</ESS><CONSUMER>CommandLineEventConsumer=\"x\"</CONSUMER></Operation_ESStoConsumerBinding></UserData>")!;
        Assert.Equal(("wmi", "create", "CommandLineEventConsumer=\"x\""), (wmi.Category, wmi.Action, wmi.Path));
        Assert.Null(Map(9999, "<EventData />"));
    }
}
