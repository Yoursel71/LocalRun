using System.Xml.Linq;

namespace LocalRun.Agent;

/// <summary>
/// Turns records of Windows' own event logs into telemetry. These logs confirm that a
/// change took effect, but most do not name the process behind it, so none is reported.
/// </summary>
internal static class WindowsLogMapper
{
    public const string SystemQuery = "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=104]]";
    public const string SecurityQuery = "*[System[EventID=1102 or EventID=4720]]";
    public const string DefenderQuery = "*[System[EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012]]";
    public const string WmiQuery = "*[System[EventID=5861]]";

    public static TelemetryEvent? Map(string xml, DateTimeOffset timestamp)
    {
        var document = XDocument.Parse(xml);
        var id = int.TryParse(Element(document, "EventID"), out var value) ? value : 0;
        string? Field(string name) =>
            document.Descendants().FirstOrDefault(item => item.Name.LocalName == "Data" && (string?)item.Attribute("Name") == name)?.Value
            ?? document.Descendants().FirstOrDefault(item => item.Name.LocalName == "UserData")?.Descendants().FirstOrDefault(item => item.Name.LocalName == name)?.Value;
        TelemetryEvent Event(string category, string action, string? target, Dictionary<string, object?>? extra = null)
        {
            var metadata = extra ?? new();
            metadata["event_id"] = id;
            return new TelemetryEvent { Timestamp = timestamp, Category = category, Action = action, Path = target, Metadata = metadata };
        }

        switch (id)
        {
            case 1102: return Event("defense", "event_log_cleared", "Security", new() { ["user"] = Field("SubjectUserName") });
            case 104: return Event("defense", "event_log_cleared", Field("Channel") ?? "System", new() { ["user"] = Field("SubjectUserName") });
            case 4720: return Event("account", "create", Field("TargetUserName"), new() { ["created_by"] = Field("SubjectUserName") });
            case 5001: return Event("defense", "defender_disabled", "Real-time protection");
            case 5010: return Event("defense", "defender_disabled", "Malware scanning");
            case 5012: return Event("defense", "defender_disabled", "Virus scanning");
            case 5007:
                // "HKLM\...\Exclusions\Paths\C:\folder = 0x0". Other settings change all the time.
                const string marker = @"\Exclusions\";
                var change = Field("New Value");
                var at = change?.IndexOf(marker, StringComparison.OrdinalIgnoreCase) ?? -1;
                if (at < 0) return null;
                var excluded = change![(at + marker.Length)..];
                var separator = excluded.IndexOf('\\');
                var end = excluded.LastIndexOf(" = ", StringComparison.Ordinal);
                return Event("defense", "defender_exclusion_added", excluded[(separator + 1)..(end > separator ? end : excluded.Length)], new() { ["kind"] = separator > 0 ? excluded[..separator] : null });
            case 5861: return Event("wmi", "create", Field("CONSUMER"), new() { ["filter"] = Field("ESS"), ["namespace"] = Field("Namespace") });
            default: return null;
        }
    }

    private static string? Element(XDocument document, string name) => document.Descendants().FirstOrDefault(item => item.Name.LocalName == name)?.Value;
}
