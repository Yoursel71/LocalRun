using System.Text.Json;

namespace LocalRun.Agent;

internal sealed class DurableEventBuffer : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly object gate = new();
    private readonly string eventsPath;
    private readonly string offsetPath;
    private readonly string sessionId;
    private readonly StreamWriter writer;
    private long acknowledged;

    public DurableEventBuffer(string directory, string sessionId)
    {
        this.sessionId = sessionId;
        Directory.CreateDirectory(directory);
        eventsPath = Path.Combine(directory, "events.ndjson");
        offsetPath = Path.Combine(directory, "events.offset");
        acknowledged = long.TryParse(File.Exists(offsetPath) ? File.ReadAllText(offsetPath) : "0", out var value) ? value : 0;
        writer = new StreamWriter(new FileStream(eventsPath, FileMode.Append, FileAccess.Write, FileShare.Read)) { AutoFlush = true };
    }

    public void Append(TelemetryEvent telemetryEvent)
    {
        var json = JsonSerializer.Serialize(telemetryEvent with { SessionId = sessionId }, JsonOptions);
        lock (gate) writer.WriteLine(json);
    }

    public IReadOnlyList<TelemetryEvent> ReadPending(int maximum)
    {
        lock (gate)
        {
            writer.Flush();
            using var stream = new FileStream(
                eventsPath, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream);
            for (long skipped = 0; skipped < acknowledged && reader.ReadLine() is not null; skipped++) { }

            var pending = new List<TelemetryEvent>(maximum);
            while (pending.Count < maximum && reader.ReadLine() is { } line)
            {
                var item = JsonSerializer.Deserialize<TelemetryEvent>(line, JsonOptions);
                if (item is not null) pending.Add(item);
            }
            return pending;
        }
    }

    public void Acknowledge(int count)
    {
        lock (gate)
        {
            acknowledged += count;
            var temporary = offsetPath + ".tmp";
            File.WriteAllText(temporary, acknowledged.ToString());
            File.Move(temporary, offsetPath, true);
        }
    }

    public void Dispose() => writer.Dispose();
}
