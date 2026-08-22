using LocalRun.Agent;
using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class SensitiveFileTargetsTests
{
    [Theory]
    [InlineData(@"C:\Users\analyst\AppData\Local\Google\Chrome\User Data\Default\Login Data")]
    [InlineData(@"C:\Users\analyst\AppData\Local\Google\Chrome\User Data\Default\Cookies")]
    [InlineData(@"C:\Users\analyst\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db")]
    [InlineData(@"C:\Users\analyst\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\logins.json")]
    [InlineData("COOKIES")]
    [InlineData("login DATA")]
    public void MatchesKnownSensitiveStoreFilenames(string path)
    {
        Assert.True(SensitiveFileTargets.IsSensitive(path));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\notepad.exe")]
    [InlineData(@"C:\Windows\System32\kernel32.dll")]
    [InlineData(@"C:\Users\analyst\Documents\Cookies\notes.txt")]
    [InlineData(@"C:\Users\analyst\Downloads\recipe.txt")]
    [InlineData("")]
    [InlineData(null)]
    public void DoesNotMatchOrdinaryOrDirectoryOnlyPaths(string? path)
    {
        Assert.False(SensitiveFileTargets.IsSensitive(path));
    }
}
