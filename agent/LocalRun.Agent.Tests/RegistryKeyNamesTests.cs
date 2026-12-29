using LocalRun.Agent;
using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class RegistryKeyNamesTests
{
    private const string Run = @"\REGISTRY\USER\S-1-5-21-1-2-3-1000\Software\Microsoft\Windows\CurrentVersion\Run";

    [Fact]
    public void AWriteIsReportedWithTheNameOfItsKey()
    {
        var names = new RegistryKeyNames();
        Assert.Null(names.Resolve(7, "")); // what real Windows sends: a number and no name
        names.Learn(7, Run);
        Assert.Equal(Run, names.Resolve(7, ""));
        Assert.Equal(Run + @"\Sub", names.Resolve(7, @"Sub\"));
        names.Forget(7);
        Assert.Null(names.Resolve(7, ""));
    }

    [Fact]
    public void KeysThatWereAlreadyOpenNeverReplaceNewerNames()
    {
        var names = new RegistryKeyNames();
        names.Learn(7, Run);
        names.LearnOlder(7, @"\REGISTRY\MACHINE\SOFTWARE\Old");
        names.LearnOlder(8, @"\REGISTRY\MACHINE\SOFTWARE\Open");
        Assert.Equal(Run, names.Resolve(7, null));
        Assert.Equal(@"\REGISTRY\MACHINE\SOFTWARE\Open", names.Resolve(8, null));
    }

    [Theory]
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Evil", @"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\Evil")]
    [InlineData(@"\Registry\Machine\System\ControlSet002", @"\Registry\Machine\System\CurrentControlSet")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\ControlSet001\Services", @"\REGISTRY\MACHINE\SOFTWARE\ControlSet001\Services")]
    public void TheActiveControlSetHasItsUsualName(string kernel, string expected)
    {
        var names = new RegistryKeyNames();
        Assert.Equal(expected, names.Resolve(0, kernel));
        names.Learn(9, kernel);
        Assert.Equal(expected, names.Resolve(9, ""));
    }

    [Fact]
    public void AnUnknownParentKeepsTheRelativeName() => Assert.Equal(@"Software\Test", new RegistryKeyNames().Resolve(5, @"Software\Test"));

    [Fact]
    public void OnlyExactRepeatsWithinTheWindowAreDropped()
    {
        var filter = new RepeatFilter(TimeSpan.FromSeconds(10));
        var start = DateTimeOffset.UnixEpoch;
        Assert.False(filter.IsRepeat(1, @"modify|\A|x", start));
        Assert.True(filter.IsRepeat(1, @"MODIFY|\a|X", start.AddSeconds(9)));
        Assert.False(filter.IsRepeat(1, @"modify|\A|x", start.AddSeconds(11)));
        Assert.False(filter.IsRepeat(2, @"modify|\A|x", start.AddSeconds(1)));
        Assert.False(filter.IsRepeat(1, @"modify|\A|y", start.AddSeconds(1)));
    }
}
