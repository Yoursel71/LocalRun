using LocalRun.Agent;
using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class EtwEventNameMatcherTests
{
    public static TheoryData<string, string, string> KnownKernelEvents => new()
    {
        { "Process/Start", "process", "create" },
        { "Process/DCStart", "process", "create" },
        { "Process/Stop", "process", "terminate" },
        { "Process/End", "process", "terminate" },
        { "Process/DCStop", "process", "terminate" },
        { "FileIO/Create", "file", "create" },
        { "FileIO/FileCreate", "file", "create" },
        { "FileIO/Write", "file", "write" },
        { "FileIO/Rename", "file", "rename" },
        { "FileIO/Delete", "file", "delete" },
        { "FileIO/FileDelete", "file", "delete" },
        { "TcpIp/Connect", "network", "connect" },
        { "TcpIp/ConnectIPV6", "network", "connect" },
        { "TcpIp/Send", "network", "send" },
        { "TcpIp/SendIPV6", "network", "send" },
        { "TcpIp/Recv", "network", "receive" },
        { "TcpIp/RecvIPV6", "network", "receive" },
        { "UdpIp/Send", "network", "send" },
        { "UdpIp/SendIPV6", "network", "send" },
        { "UdpIp/Recv", "network", "receive" },
        { "UdpIp/RecvIPV6", "network", "receive" },
        { "Image/Load", "image", "load" },
        { "Image/DCStart", "image", "load" },
        { "Registry/Create", "registry", "create" },
        { "Registry/SetValue", "registry", "modify" },
        { "Registry/Delete", "registry", "delete" },
        { "Registry/DeleteValue", "registry", "delete" },
    };

    [Theory]
    [MemberData(nameof(KnownKernelEvents))]
    public void MatchesKnownKernelEventVariants(string eventName, string category, string action)
    {
        var match = EtwEventNameMatcher.MatchKernelEvent(eventName);
        Assert.NotNull(match);
        Assert.Equal(category, match.Value.Category);
        Assert.Equal(action, match.Value.Action);
    }

    [Fact]
    public void MatchingIsCaseInsensitiveAndRejectsUnknownEvents()
    {
        Assert.Equal("network", EtwEventNameMatcher.MatchKernelEvent("tcpip/connectipv6")?.Category);
        Assert.Null(EtwEventNameMatcher.MatchKernelEvent("DiskIO/Read"));
        Assert.Null(EtwEventNameMatcher.MatchKernelEvent("Registry/KCBCreate"));
        Assert.Null(EtwEventNameMatcher.MatchKernelEvent("Registry/Open"));
        Assert.Null(EtwEventNameMatcher.MatchKernelEvent("Registry/QueryValue"));
        Assert.Null(EtwEventNameMatcher.MatchKernelEvent(null));
    }

    [Theory]
    [InlineData("EventID(3006)", 3006)]
    [InlineData("DnsQuery", 0)]
    [InlineData("QueryStart", 0)]
    [InlineData("NameResolution", 0)]
    public void RecognizesDnsQueryEventVariants(string eventName, int eventId)
    {
        Assert.True(EtwEventNameMatcher.IsDnsQueryEvent(eventName, eventId));
    }

    [Fact]
    public void RejectsNonQueryDnsProviderEvents()
    {
        Assert.False(EtwEventNameMatcher.IsDnsQueryEvent("DnsServerValidationSuccess", 1003));
    }
}
