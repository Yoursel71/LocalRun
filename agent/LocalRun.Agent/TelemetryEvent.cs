using System.Text.Json.Serialization;

namespace LocalRun.Agent;

internal sealed record TelemetryEvent
{
    [JsonPropertyName("event_id")] public string EventId { get; init; } = Guid.NewGuid().ToString("N");
    [JsonPropertyName("session_id")] public string? SessionId { get; init; }
    [JsonPropertyName("timestamp")] public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    [JsonPropertyName("category")] public required string Category { get; init; }
    [JsonPropertyName("action")] public required string Action { get; init; }
    [JsonPropertyName("process_id")] public int? ProcessId { get; init; }
    [JsonPropertyName("parent_process_id")] public int? ParentProcessId { get; init; }
    [JsonPropertyName("process_name")] public string? ProcessName { get; init; }
    [JsonPropertyName("command_line")] public string? CommandLine { get; init; }
    [JsonPropertyName("path")] public string? Path { get; init; }
    [JsonPropertyName("registry_key")] public string? RegistryKey { get; init; }
    [JsonPropertyName("remote_ip")] public string? RemoteIp { get; init; }
    [JsonPropertyName("remote_port")] public int? RemotePort { get; init; }
    [JsonPropertyName("local_ip")] public string? LocalIp { get; init; }
    [JsonPropertyName("local_port")] public int? LocalPort { get; init; }
    [JsonPropertyName("protocol")] public string? Protocol { get; init; }
    [JsonPropertyName("domain")] public string? Domain { get; init; }
    [JsonPropertyName("sha256")] public string? Sha256 { get; init; }
    [JsonPropertyName("metadata")] public Dictionary<string, object?> Metadata { get; init; } = new();
}

internal sealed record SessionDescriptor(
    [property: JsonPropertyName("session_id")] string SessionId,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("hostname")] string Hostname,
    [property: JsonPropertyName("agent_version")] string AgentVersion,
    [property: JsonPropertyName("started_at")] DateTimeOffset StartedAt);
