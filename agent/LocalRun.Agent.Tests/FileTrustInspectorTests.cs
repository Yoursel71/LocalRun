using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class FileTrustInspectorTests
{
    [Fact]
    public async Task InspectionIsBestEffortAndCached()
    {
        var inspector = new FileTrustInspector();
        var path = typeof(FileTrustInspectorTests).Assembly.Location;
        var first = await inspector.InspectAsync(path, CancellationToken.None);
        var second = await inspector.InspectAsync(path, CancellationToken.None);

        Assert.Same(first, second);
        Assert.NotNull(first.SignatureValid);
        Assert.False(string.IsNullOrWhiteSpace(first.OriginalFilename));
    }

    [Fact]
    public async Task SignedWindowsBinaryVerificationDoesNotThrow()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"dotnet\dotnet.exe"),
        }.Where(File.Exists).ToArray();
        if (candidates.Length == 0) return;

        var inspector = new FileTrustInspector();
        var results = await Task.WhenAll(candidates.Select(path => inspector.InspectAsync(path, CancellationToken.None)));

        Assert.Contains(results, result => result.Signed);
        Assert.All(results, result => Assert.Contains(result.SignatureValid, new[] { "true", "false", "unknown" }));
    }
}
