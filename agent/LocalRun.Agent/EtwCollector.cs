using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace LocalRun.Agent;

internal sealed class EtwCollector : IDisposable
{
    private readonly Action<TelemetryEvent> emit;
    private readonly CancellationToken cancellationToken;
    private readonly int ownProcessId = Environment.ProcessId;
    private TraceEventSession? session;
    private Task? processingTask;

    public EtwCollector(Action<TelemetryEvent> emit, CancellationToken cancellationToken)
    {
        this.emit = emit;
        this.cancellationToken = cancellationToken;
    }

    public void Start(string sessionId)
    {
        if (TraceEventSession.IsElevated() != true)
            throw new InvalidOperationException("Native kernel ETW capture requires an elevated Administrator console.");

        session = new TraceEventSession($"LocalRun-{sessionId}") { StopOnDispose = true };
        session.EnableKernelProvider(
            KernelTraceEventParser.Keywords.Process |
            KernelTraceEventParser.Keywords.ImageLoad |
            KernelTraceEventParser.Keywords.FileIO |
            KernelTraceEventParser.Keywords.FileIOInit |
            KernelTraceEventParser.Keywords.Registry |
            KernelTraceEventParser.Keywords.NetworkTCPIP);
        session.EnableProvider("Microsoft-Windows-DNS-Client", TraceEventLevel.Informational, ulong.MaxValue);
        session.Source.Kernel.All += OnKernelEvent;
        session.Source.Dynamic.All += OnDynamicEvent;
        processingTask = Task.Run(() => session.Source.Process(), cancellationToken);
    }

    private void OnKernelEvent(TraceEvent data)
    {
        if (data.ProcessID == ownProcessId) return;
        try
        {
            var name = data.EventName;
            if (name.Contains("Process/Start", StringComparison.OrdinalIgnoreCase)) EmitProcess(data, "create");
            else if (name.Contains("Process/Stop", StringComparison.OrdinalIgnoreCase)) EmitProcess(data, "terminate");
            else if (name.Contains("FileIO/Write", StringComparison.OrdinalIgnoreCase)) EmitFile(data, "write");
            else if (name.Contains("FileIO/Rename", StringComparison.OrdinalIgnoreCase)) EmitFile(data, "rename");
            else if (name.Contains("FileIO/Delete", StringComparison.OrdinalIgnoreCase) || name.Contains("FileIO/FileDelete", StringComparison.OrdinalIgnoreCase)) EmitFile(data, "delete");
            else if (name.Contains("FileIO/FileCreate", StringComparison.OrdinalIgnoreCase) || IsCreatedFile(data)) EmitFile(data, "create");
            else if (name.Contains("Registry/", StringComparison.OrdinalIgnoreCase)) EmitRegistry(data);
            else if (name.Contains("TcpIp/Connect", StringComparison.OrdinalIgnoreCase)) EmitNetwork(data, "tcp", "connect");
            else if (name.Contains("UdpIp/Send", StringComparison.OrdinalIgnoreCase)) EmitNetwork(data, "udp", "send");
            else if (name.Contains("Image/Load", StringComparison.OrdinalIgnoreCase)) EmitImage(data);
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"Ignored undecodable ETW event {data.EventName}: {exception.Message}");
        }
    }

    private void OnDynamicEvent(TraceEvent data)
    {
        if (!data.ProviderName.Equals("Microsoft-Windows-DNS-Client", StringComparison.OrdinalIgnoreCase)) return;
        var domain = Text(data, "QueryName", "Name", "HostName");
        if (string.IsNullOrWhiteSpace(domain)) return;
        emit(new TelemetryEvent
        {
            Timestamp = Timestamp(data), Category = "dns", Action = "query",
            ProcessId = ValidPid(data.ProcessID), ProcessName = data.ProcessName, Domain = domain,
            Metadata = new() { ["event_name"] = data.EventName, ["event_id"] = data.ID }
        });
    }

    private void EmitProcess(TraceEvent data, string action) => emit(new TelemetryEvent
    {
        Timestamp = Timestamp(data), Category = "process", Action = action,
        ProcessId = ValidPid(data.ProcessID), ParentProcessId = Integer(data, "ParentID", "ParentProcessID"),
        ProcessName = Text(data, "ImageFileName") ?? data.ProcessName,
        CommandLine = Text(data, "CommandLine"), Path = Text(data, "ImageFileName", "FileName"),
        Metadata = new() { ["etw_event"] = data.EventName }
    });

    private void EmitFile(TraceEvent data, string action)
    {
        var path = Text(data, "FileName", "OpenPath", "FilePath");
        if (string.IsNullOrWhiteSpace(path)) return;
        emit(new TelemetryEvent
        {
            Timestamp = Timestamp(data), Category = "file", Action = action,
            ProcessId = ValidPid(data.ProcessID), ProcessName = data.ProcessName, Path = path,
            Metadata = new() { ["etw_event"] = data.EventName }
        });
        if (action == "create" && IsExecutable(path)) _ = HashWhenReadyAsync(path, data.ProcessID, data.ProcessName);
    }

    private void EmitRegistry(TraceEvent data)
    {
        var eventName = data.EventName;
        var action = eventName.Contains("Delete", StringComparison.OrdinalIgnoreCase) ? "delete" :
            eventName.Contains("SetValue", StringComparison.OrdinalIgnoreCase) ? "modify" :
            eventName.Contains("Create", StringComparison.OrdinalIgnoreCase) ? "create" : null;
        var key = Text(data, "KeyName", "KeyPath");
        if (action is null || string.IsNullOrWhiteSpace(key)) return;
        var item = new TelemetryEvent
        {
            Timestamp = Timestamp(data), Category = "registry", Action = action,
            ProcessId = ValidPid(data.ProcessID), ProcessName = data.ProcessName, RegistryKey = key,
            Metadata = new() { ["value_name"] = Text(data, "ValueName"), ["etw_event"] = eventName }
        };
        emit(item);
        if (IsPersistenceKey(key)) emit(item with { EventId = Guid.NewGuid().ToString("N"), Category = "persistence" });
    }

    private void EmitNetwork(TraceEvent data, string protocol, string action) => emit(new TelemetryEvent
    {
        Timestamp = Timestamp(data), Category = "network", Action = action,
        ProcessId = ValidPid(data.ProcessID), ProcessName = data.ProcessName, Protocol = protocol,
        LocalIp = Address(data, "saddr", "SourceAddress"), LocalPort = Integer(data, "sport", "SourcePort"),
        RemoteIp = Address(data, "daddr", "DestAddress"), RemotePort = Integer(data, "dport", "DestPort"),
        Metadata = new() { ["etw_event"] = data.EventName }
    });

    private void EmitImage(TraceEvent data)
    {
        var path = Text(data, "FileName", "ImageFileName");
        if (string.IsNullOrWhiteSpace(path)) return;
        emit(new TelemetryEvent
        {
            Timestamp = Timestamp(data), Category = "image", Action = "load", ProcessId = ValidPid(data.ProcessID),
            ProcessName = data.ProcessName, Path = path, Metadata = new() { ["etw_event"] = data.EventName }
        });
    }

    private async Task HashWhenReadyAsync(string path, int processId, string processName)
    {
        await Task.Delay(750, cancellationToken).ConfigureAwait(false);
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            emit(new TelemetryEvent
            {
                Category = "file", Action = "hash", ProcessId = ValidPid(processId), ProcessName = processName,
                Path = path, Sha256 = Convert.ToHexString(hash).ToLowerInvariant()
            });
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { }
    }

    private static bool IsCreatedFile(TraceEvent data)
    {
        if (!data.EventName.Contains("FileIO/Create", StringComparison.OrdinalIgnoreCase)) return false;
        var disposition = Integer(data, "CreateDisposition");
        return disposition is 0 or 2 or 3 or 4 or 5;
    }

    private static bool IsExecutable(string path) => new[] { ".exe", ".dll", ".sys", ".scr", ".com" }.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase);
    private static bool IsPersistenceKey(string key) => new[] { "\\CurrentVersion\\Run", "\\CurrentVersion\\RunOnce", "\\Winlogon", "\\Services\\", "\\TaskCache\\" }.Any(value => key.Contains(value, StringComparison.OrdinalIgnoreCase));
    private static DateTimeOffset Timestamp(TraceEvent data) => new(data.TimeStamp.ToUniversalTime());
    private static int? ValidPid(int value) => value > 0 ? value : null;
    private static string? Text(TraceEvent data, params string[] names) => Value(data, names)?.ToString();
    private static int? Integer(TraceEvent data, params string[] names) => Value(data, names) is { } value && int.TryParse(value.ToString(), out var result) ? result : null;
    private static object? Value(TraceEvent data, params string[] names)
    {
        foreach (var name in names)
            if (data.PayloadNames.Contains(name, StringComparer.OrdinalIgnoreCase))
                return data.PayloadValue(Array.FindIndex(data.PayloadNames, item => item.Equals(name, StringComparison.OrdinalIgnoreCase)));
        return null;
    }
    private static string? Address(TraceEvent data, params string[] names)
    {
        var value = Value(data, names);
        if (value is uint ipv4) return new IPAddress(BitConverter.GetBytes(ipv4)).ToString();
        return value?.ToString();
    }

    public void Dispose()
    {
        session?.Dispose();
        try { processingTask?.Wait(TimeSpan.FromSeconds(2)); } catch { }
    }
}
