namespace LocalRun.Agent;

internal readonly record struct EtwEventMatch(string Category, string Action);

internal static class EtwEventNameMatcher
{
    private static readonly Dictionary<string, EtwEventMatch> KernelEvents = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Process/Start"] = new("process", "create"),
        ["Process/DCStart"] = new("process", "create"),
        ["Process/Stop"] = new("process", "terminate"),
        ["Process/End"] = new("process", "terminate"),
        ["Process/DCStop"] = new("process", "terminate"),
        ["FileIO/Create"] = new("file", "create"),
        ["FileIO/FileCreate"] = new("file", "create"),
        ["FileIO/Write"] = new("file", "write"),
        ["FileIO/Rename"] = new("file", "rename"),
        ["FileIO/Delete"] = new("file", "delete"),
        ["FileIO/FileDelete"] = new("file", "delete"),
        ["TcpIp/Connect"] = new("network", "connect"),
        ["TcpIp/ConnectIPV6"] = new("network", "connect"),
        ["TcpIp/Send"] = new("network", "send"),
        ["TcpIp/SendIPV6"] = new("network", "send"),
        ["TcpIp/Recv"] = new("network", "receive"),
        ["TcpIp/RecvIPV6"] = new("network", "receive"),
        ["UdpIp/Send"] = new("network", "send"),
        ["UdpIp/SendIPV6"] = new("network", "send"),
        ["UdpIp/Recv"] = new("network", "receive"),
        ["UdpIp/RecvIPV6"] = new("network", "receive"),
        ["Image/Load"] = new("image", "load"),
        ["Image/DCStart"] = new("image", "load"),
    };

    public static EtwEventMatch? MatchKernelEvent(string? eventName)
    {
        if (string.IsNullOrWhiteSpace(eventName)) return null;
        var normalized = eventName.Trim();
        if (KernelEvents.TryGetValue(normalized, out var match)) return match;
        if (normalized.StartsWith("Registry/", StringComparison.OrdinalIgnoreCase))
            return new EtwEventMatch("registry", "inspect");
        return null;
    }

    public static bool IsDnsQueryEvent(string? eventName, int eventId)
    {
        if (eventId is >= 3006 and <= 3020) return true;
        if (string.IsNullOrWhiteSpace(eventName)) return false;
        return eventName.Contains("Query", StringComparison.OrdinalIgnoreCase)
            || eventName.Contains("Lookup", StringComparison.OrdinalIgnoreCase)
            || eventName.Contains("Resolution", StringComparison.OrdinalIgnoreCase);
    }
}
