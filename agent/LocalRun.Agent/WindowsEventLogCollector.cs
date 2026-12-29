using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;

namespace LocalRun.Agent;

internal sealed class WindowsEventLogCollector : IDisposable
{
    private readonly Action<TelemetryEvent> emit;
    private readonly List<EventLogWatcher> watchers = new();

    public WindowsEventLogCollector(Action<TelemetryEvent> emit) => this.emit = emit;

    public void Start()
    {
        Watch("System", "*[System[Provider[@Name='Service Control Manager'] and (EventID=1072 or EventID=7040 or EventID=7045 or EventID=7046)]]", OnServiceEvent);
        try
        {
            Watch("Microsoft-Windows-TaskScheduler/Operational", "*[System[(EventID=106 or EventID=140 or EventID=141)]]", OnTaskEvent);
        }
        catch (EventLogException exception)
        {
            Console.Error.WriteLine($"Task Scheduler event channel is unavailable: {exception.Message}");
        }
        foreach (var (channel, query) in new[]
        {
            ("System", WindowsLogMapper.SystemQuery), ("Security", WindowsLogMapper.SecurityQuery),
            ("Microsoft-Windows-Windows Defender/Operational", WindowsLogMapper.DefenderQuery),
            ("Microsoft-Windows-WMI-Activity/Operational", WindowsLogMapper.WmiQuery),
        })
        {
            // A missing channel costs its own events, never the rest of the capture.
            try { Watch(channel, query, OnMappedEvent); }
            catch (Exception exception) when (exception is EventLogException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"{channel} event channel is unavailable: {exception.Message}");
            }
        }
    }

    private void Watch(string path, string xpath, Action<EventRecord> handler)
    {
        var watcher = new EventLogWatcher(new EventLogQuery(path, PathType.LogName, xpath));
        watcher.EventRecordWritten += (_, args) =>
        {
            if (args.EventException is not null) { Console.Error.WriteLine(args.EventException.Message); return; }
            if (args.EventRecord is not null) using (args.EventRecord) handler(args.EventRecord);
        };
        watcher.Enabled = true;
        watchers.Add(watcher);
    }

    private void OnMappedEvent(EventRecord record)
    {
        var timestamp = record.TimeCreated is { } time ? new DateTimeOffset(time.ToUniversalTime()) : DateTimeOffset.UtcNow;
        if (WindowsLogMapper.Map(record.ToXml(), timestamp) is { } item) emit(item);
    }

    private void OnServiceEvent(EventRecord record)
    {
        var data = EventData(record);
        var action = record.Id switch { 7045 => "create", 1072 or 7046 => "delete", _ => "modify" };
        emit(new TelemetryEvent
        {
            Timestamp = record.TimeCreated is { } time ? new DateTimeOffset(time.ToUniversalTime()) : DateTimeOffset.UtcNow,
            Category = "service", Action = action,
            Path = First(data, "ImagePath", "ServiceFileName"),
            Metadata = new()
            {
                ["service_name"] = First(data, "ServiceName", "param1"),
                ["start_type"] = First(data, "StartType", "ServiceStartType", "param4"),
                ["account"] = First(data, "AccountName", "param5"), ["event_id"] = record.Id
            }
        });
    }

    private void OnTaskEvent(EventRecord record)
    {
        var data = EventData(record);
        emit(new TelemetryEvent
        {
            Timestamp = record.TimeCreated is { } time ? new DateTimeOffset(time.ToUniversalTime()) : DateTimeOffset.UtcNow,
            Category = "task", Action = record.Id == 106 ? "create" : record.Id == 141 ? "delete" : "modify",
            Path = First(data, "TaskName"),
            Metadata = new() { ["user"] = First(data, "UserName", "UserContext"), ["event_id"] = record.Id }
        });
    }

    private static Dictionary<string, string?> EventData(EventRecord record)
    {
        var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var document = XDocument.Parse(record.ToXml());
        var elements = document.Descendants().Where(element => element.Name.LocalName == "Data");
        var index = 0;
        foreach (var element in elements)
        {
            var name = element.Attribute("Name")?.Value ?? $"param{++index}";
            result[name] = element.Value;
        }
        return result;
    }

    private static string? First(Dictionary<string, string?> data, params string[] names) => names.Select(name => data.GetValueOrDefault(name)).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));

    public void Dispose()
    {
        foreach (var watcher in watchers) { watcher.Enabled = false; watcher.Dispose(); }
    }
}
