using LocalRun.Agent;
using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class SandboxRunnerTests
{
    [Fact]
    public void OnlyTheRunnerBesideTheAgentIsLeftOut()
    {
        var folder = Path.Combine("C:", "Program Files", "LocalRun");
        var runner = new SandboxRunner(
            [(10, Path.Combine(folder, "localrun.runner.EXE")), (11, Path.Combine("C:", "Users", "lab", "LocalRun.Runner.exe")), (12, null)], folder);
        Assert.True(runner.Is(10));
        Assert.False(runner.Is(11));
        Assert.False(runner.Is(12));
        runner.Ended(10); // Windows gives the number to another program later
        Assert.False(runner.Is(10));
    }
}
