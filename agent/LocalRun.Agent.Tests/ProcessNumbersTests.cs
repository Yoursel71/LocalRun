using LocalRun.Agent;
using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class ProcessNumbersTests
{
    [Fact]
    public void EveryOwnerOfANumberIsAProcessOfItsOwn()
    {
        var numbers = new ProcessNumbers();
        Assert.Equal(896, numbers.Of(896));
        numbers.Started(896);
        numbers.Started(896); // in the list of running processes and in its own start event
        Assert.Equal(896, numbers.Of(896));
        numbers.Ended(896);
        Assert.Equal(896, numbers.Of(896)); // events that arrive late still belong to it
        numbers.Started(896);
        Assert.Equal(897, numbers.Of(896));
        Assert.Equal(897, numbers.Of(897)); // already numbered
        for (var i = 0; i < 6; i++) { numbers.Ended(896); numbers.Started(896); }
        Assert.Equal(899, numbers.Of(896)); // never the number of another process
        Assert.Equal(900, numbers.Of(900));
        Assert.Null(numbers.Of((int?)null));
    }

    [Fact]
    public void AProcessThatEndedBeforeItsStartWasSeenIsNotReused()
    {
        var numbers = new ProcessNumbers();
        numbers.Ended(500);
        numbers.Started(500);
        Assert.Equal(501, numbers.Of(500));
        numbers.Started(4);
        numbers.Ended(4);
        numbers.Started(4);
        Assert.Equal(4, numbers.Of(4));
    }
}
