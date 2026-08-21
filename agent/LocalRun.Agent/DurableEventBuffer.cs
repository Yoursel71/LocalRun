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
            return File.ReadLines(eventsPath)
                .Skip(checked((int)Math.Min(acknowledged, int.MaxValue)))
                .Take(maximum)
                .Select(line => JsonSerializer.Deserialize<TelemetryEvent>(line, JsonOptions))
                .Where(item => item is not null)
                .Cast<TelemetryEvent>()
                .ToList();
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
