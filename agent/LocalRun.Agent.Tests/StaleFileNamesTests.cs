using LocalRun.Agent;
using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class StaleFileNamesTests
{
    private const int NotFound = unchecked((int)0xC0000034);

    [Fact]
    public void AFailedOpenLeavesNoName()
    {
        var names = new StaleFileNames();
        Assert.False(names.IsStale(1)); // opened before the trace began
        names.Opening(request: 90, file: 1);
        Assert.False(names.IsStale(1));
        names.Ended(90, NotFound);
        Assert.True(names.IsStale(1));
        names.Opening(91, 1);
        names.Ended(91, 0);
        names.Ended(91, NotFound); // the same request number used again for something else
        Assert.False(names.IsStale(1));
        names.Closed(1);
        Assert.True(names.IsStale(1));
        Assert.False(names.IsStale(2));
    }

    [Fact]
    public void MemoryStaysBounded()
    {
        var names = new StaleFileNames(capacity: 2);
        for (ulong file = 1; file <= 5; file++) names.Closed(file);
        Assert.True(names.IsStale(5));
        Assert.False(names.IsStale(1));
    }
}
