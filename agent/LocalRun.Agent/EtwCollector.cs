using System.Diagnostics;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace LocalRun.Agent;

internal sealed class EtwCollector : IDisposable
{
    private const string ProcessAuditProvider = "Microsoft-Windows-Kernel-Audit-API-Calls";
    private readonly Action<TelemetryEvent> emit;
    private readonly CancellationToken cancellationToken;
    private readonly int ownProcessId = Environment.ProcessId;
    private readonly ConcurrentDictionary<string, byte> kernelEventNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> dnsEventNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly TelemetryCounters counters = new();
    private readonly FileTrustInspector trustInspector = new();
    private readonly OncePerProcess sensitiveOpens = new();
    private readonly OncePerProcess injections = new();
    private readonly RemoteThreadFilter remoteThreads = new();
    private readonly ImagePathWait pathWait = new(TimeSpan.FromSeconds(2));
    private readonly SandboxRunner runner = SandboxRunner.Find();
    private readonly RegistryKeyNames keyNames = new();
    private readonly ProcessNumbers numbers = new();
    private readonly StaleFileNames fileNames = new();
    private readonly RepeatFilter registryRepeats = new(TimeSpan.FromSeconds(10));
    private readonly RepeatFilter dnsRepeats = new(TimeSpan.FromSeconds(5));
    private readonly ConcurrentDictionary<int, string> processNames = new();
    private int? lsassPid;
    private TraceEventSession? session;
    private Task? processingTask;
    private Task? diagnosticsTask;
    private CancellationTokenSource? diagnosticsCancellation;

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
            KernelTraceEventParser.Keywords.Thread |
            KernelTraceEventParser.Keywords.ImageLoad |
            KernelTraceEventParser.Keywords.FileIO |
            KernelTraceEventParser.Keywords.FileIOInit |
            KernelTraceEventParser.Keywords.Registry |
            KernelTraceEventParser.Keywords.NetworkTCPIP);
        session.EnableProvider("Microsoft-Windows-DNS-Client", TraceEventLevel.Informational, ulong.MaxValue);
        lsassPid = FindLsass();
        // Reports OpenProcess calls. Undocumented by Microsoft, so its absence is not an error.
        try { session.EnableProvider(ProcessAuditProvider, TraceEventLevel.Informational, ulong.MaxValue); }
        catch (Exception exception) { Console.Error.WriteLine($"[warning] LSASS access is not monitored: {exception.Message}"); }

        var kernel = session.Source.Kernel;
        kernel.All += OnKernelEvent;
        kernel.ProcessStartGroup += data => HandleProcess(data, "create");
        kernel.ProcessEndGroup += data => HandleProcess(data, "terminate");
        kernel.ThreadStart += HandleThreadStart;
        kernel.FileIOCreate += data => { fileNames.Opening(data.IrpPtr, data.FileObject); HandleFileCreate(data); };
        kernel.FileIOOperationEnd += data => fileNames.Ended(data.IrpPtr, data.NtStatus);
        kernel.FileIOClose += data => fileNames.Closed(data.FileObject);
        kernel.FileIOFileCreate += data => HandleFile(data, "create");
        kernel.FileIOWrite += data => { if (!fileNames.IsStale(data.FileObject)) HandleFile(data, "write"); };
        kernel.FileIORename += data => { if (!fileNames.IsStale(data.FileObject)) HandleFile(data, "rename"); };
        kernel.FileIODelete += data => { if (!fileNames.IsStale(data.FileObject)) HandleFile(data, "delete"); };
        kernel.FileIOFileDelete += data => HandleFile(data, "delete");
        kernel.RegistryKCBCreate += data => keyNames.Learn(data.KeyHandle, data.KeyName);
        kernel.RegistryKCBDelete += data => keyNames.Forget(data.KeyHandle);
        kernel.RegistryCreate += data => HandleRegistry(data, "create");
        kernel.RegistrySetValue += data => HandleRegistry(data, "modify");
        kernel.RegistryDelete += data => HandleRegistry(data, "delete");
        kernel.RegistryDeleteValue += data => HandleRegistry(data, "delete");
        kernel.TcpIpConnect += data => HandleNetwork(data, "tcp", "connect");
        kernel.TcpIpConnectIPV6 += data => HandleNetwork(data, "tcp", "connect");
        kernel.TcpIpSend += data => HandleNetwork(data, "tcp", "send");
        kernel.TcpIpSendIPV6 += data => HandleNetwork(data, "tcp", "send");
        kernel.TcpIpRecv += data => HandleNetwork(data, "tcp", "receive");
        kernel.TcpIpRecvIPV6 += data => HandleNetwork(data, "tcp", "receive");
        kernel.UdpIpSend += data => HandleNetwork(data, "udp", "send");
        kernel.UdpIpSendIPV6 += data => HandleNetwork(data, "udp", "send");
        kernel.UdpIpRecv += data => HandleNetwork(data, "udp", "receive");
        kernel.UdpIpRecvIPV6 += data => HandleNetwork(data, "udp", "receive");
        kernel.ImageLoadGroup += HandleImage;
        session.Source.Dynamic.All += OnDynamicEvent;

        diagnosticsCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        diagnosticsTask = Task.Run(() => MonitorTelemetryAsync(diagnosticsCancellation.Token), diagnosticsCancellation.Token);
        processingTask = Task.Run(() => session.Source.Process(), cancellationToken);
        LearnOpenKeys();
    }

    private void OnKernelEvent(TraceEvent data)
    {
        LogKernelEventName(data.EventName);
        // Typed parser callbacks handle emission. All remains attached only for
        // one-time event-name diagnostics across Windows builds.
    }

    private void OnDynamicEvent(TraceEvent data)
    {
        if (data.ProviderName.Equals(ProcessAuditProvider, StringComparison.OrdinalIgnoreCase)) { Handle(data, () => EmitLsassRead(data)); return; }
        if (!data.ProviderName.Equals("Microsoft-Windows-DNS-Client", StringComparison.OrdinalIgnoreCase)) return;
        try
        {
            LogDnsEvent(data);
            if (!EtwEventNameMatcher.IsDnsQueryEvent(data.EventName, (int)data.ID)) return;
            var domain = Text(data, "QueryName", "HostName", "Name", "DnsQueryName", "Query", "QueryString", "RecordName", "NodeName", "OriginalName");
            if (string.IsNullOrWhiteSpace(domain)) return;
            // One lookup causes several events, some of them logged by the DNS service for its client.
            var client = Integer(data, "ClientPID", "ClientProcessId", "ProcessId") ?? ValidPid(data.ProcessID);
            if (client == ownProcessId || (client is { } asking && (runner.Is(asking) || dnsRepeats.IsRepeat(asking, domain, Timestamp(data))))) return;
            Publish(new TelemetryEvent
            {
                Timestamp = Timestamp(data), Category = "dns", Action = "query", ProcessId = numbers.Of(client),
                ProcessName = client is { } known && processNames.TryGetValue(known, out var name) ? name : data.ProcessName, Domain = domain.Trim().TrimEnd('.'),
                Metadata = new() { ["event_name"] = data.EventName, ["event_id"] = data.ID }
            });
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"Ignored undecodable DNS ETW event {data.EventName}: {exception.Message}");
        }
    }

    private void HandleProcess(TraceEvent data, string action) => Handle(data, () => EmitProcess(data, action));
    private void HandleFile(TraceEvent data, string action) => Handle(data, () => EmitFile(data, action));
    private void HandleRegistry(RegistryTraceData data, string action) => Handle(data, () => EmitRegistry(data, action));
    private void HandleNetwork(TraceEvent data, string protocol, string action) => Handle(data, () => EmitNetwork(data, protocol, action));
    private void HandleImage(TraceEvent data) => Handle(data, () => EmitImage(data));

    private void HandleThreadStart(ThreadTraceData data)
    {
        // Every thread passes through the filter so that first threads are consumed.
        if (!remoteThreads.IsRemote(data.ProcessID, data.ParentProcessID) || data.ParentProcessID == ownProcessId) return;
        Handle(data, () => EmitInjection(data, "remote_thread", data.ParentProcessID, data.ProcessID, null));
    }

    private void EmitLsassRead(TraceEvent data)
    {
        const int openProcess = 5;
        if ((int)data.ID != openProcess || Integer(data, "TargetProcessId") is not { } target) return;
        var access = Number(data, "DesiredAccess") ?? 0;
        if (LsassAccess.IsMemoryRead(target, lsassPid, data.ProcessID, access, Number(data, "ReturnCode") ?? -1))
            EmitInjection(data, "process_access", data.ProcessID, target, $"0x{access:x}");
    }

    private void EmitInjection(TraceEvent data, string action, int source, int target, string? access)
    {
        if (!injections.First(source, $"{action}|{target}")) return;
        var targetName = processNames.GetValueOrDefault(target) ?? (target == lsassPid ? "lsass.exe" : null);
        Publish(new TelemetryEvent
        {
            Timestamp = Timestamp(data), Category = "injection", Action = action, ProcessId = numbers.Of(source),
            ProcessName = processNames.GetValueOrDefault(source), Path = targetName ?? $"pid:{target}",
            Metadata = new() { ["target_pid"] = numbers.Of(target), ["target_image"] = targetName, ["granted_access"] = access, ["etw_event"] = data.EventName }
        });
    }

    private static int? FindLsass()
    {
        var found = Process.GetProcessesByName("lsass");
        try { return found.FirstOrDefault()?.Id; }
        finally { foreach (var process in found) process.Dispose(); }
    }

    private void HandleFileCreate(FileIOCreateTraceData data)
    {
        Handle(data, () =>
        {
            if (data.CreateDisposition != CreateDisposition.OPEN_EXISTING)
                EmitFile(data, "create");
            else if (SensitiveFileTargets.IsSensitive(data.FileName) && sensitiveOpens.First(data.ProcessID, data.FileName))
                EmitFile(data, "open_sensitive");
        });
    }

    private void Handle(TraceEvent data, Action handler)
    {
        if (data.ProcessID == ownProcessId || (runner.Is(data.ProcessID) && data is not ProcessTraceData)) return;
        try { handler(); }
        catch (Exception exception) { Debug.WriteLine($"Ignored undecodable ETW event {data.EventName}: {exception.Message}"); }
    }

    private void EmitProcess(TraceEvent data, string action)
    {
        var path = Text(data, "ImageFileName", "FileName");
        var pid = ValidPid(data.ProcessID);
        // ETW often reports only the image file name. Resolve the real location while
        // the process is alive so path-based trust and masquerade checks have evidence.
        var resolvedPath = false;
        if (pid is not null && ProcessPathResolver.NeedsResolution(path))
        {
            if (ProcessPathResolver.Resolve(pid.Value) is { Length: > 0 } full)
            {
                path = full;
                resolvedPath = true;
            }
        }
        var name = Path.GetFileName(path) is { Length: > 0 } fileName ? fileName : data.ProcessName;
        if (pid is { } current)
        {
            if (action == "create")
            {
                numbers.Started(current);
                if (name is not null) processNames[current] = name;
                // The rundown lists processes that already have their threads.
                if (!data.EventName.Contains("DCStart", StringComparison.OrdinalIgnoreCase)) remoteThreads.ProcessStarted(current);
            }
            else
            {
                PublishProcess(pathWait.Release(current));
                processNames.TryRemove(current, out _);
                runner.Ended(current);
                remoteThreads.ProcessEnded(current);
                sensitiveOpens.Forget(current);
                injections.Forget(current);
            }
        }
        var item = new TelemetryEvent
        {
            Timestamp = Timestamp(data), Category = "process", Action = action,
            ProcessId = numbers.Of(pid), ParentProcessId = numbers.Of(Integer(data, "ParentID", "ParentProcessID")),
            ProcessName = name, CommandLine = Text(data, "CommandLine"), Path = path,
            Metadata = new() { ["etw_event"] = data.EventName, ["path_resolved"] = resolvedPath }
        };
        if (action == "create" && pid is > 4 && ProcessPathResolver.NeedsResolution(path)) PublishProcess(pathWait.Hold(pid.Value, item));
        else PublishProcess(item);
        if (action == "terminate" && pid is not null)
        {
            ProcessPathResolver.Forget(pid.Value);
            numbers.Ended(pid.Value);
        }
    }

    private void PublishProcess(TelemetryEvent? item)
    {
        if (item is null) return;
        Publish(item);
        if (item.Action == "create" && item.ProcessId is { } pid && !string.IsNullOrWhiteSpace(item.Path) && Path.IsPathRooted(item.Path))
            _ = EnrichProcessAsync(item.Path, pid, item.ProcessName);
    }

    private void EmitFile(TraceEvent data, string action)
    {
        var path = Text(data, "FileName", "OpenPath", "FilePath");
        if (string.IsNullOrWhiteSpace(path)) return;
        Publish(new TelemetryEvent
        {
            Timestamp = Timestamp(data), Category = "file", Action = action,
            ProcessId = numbers.Of(ValidPid(data.ProcessID)), ProcessName = data.ProcessName, Path = path,
            Metadata = new() { ["etw_event"] = data.EventName }
        });
        if (action == "create" && IsExecutable(path)) _ = HashWhenReadyAsync(path, numbers.Of(data.ProcessID), data.ProcessName);
    }

    /// <summary>
    /// Windows lists the names of all open keys only when a trace ends, so a second trace is
    /// ended right away. The main one is already running and misses nothing in between.
    /// </summary>
    private void LearnOpenKeys()
    {
        try
        {
            using var listing = new TraceEventSession($"LocalRun-keys-{ownProcessId}") { StopOnDispose = true };
            listing.EnableKernelProvider(KernelTraceEventParser.Keywords.Registry);
            listing.Source.Kernel.RegistryKCBRundownBegin += data => keyNames.LearnOlder(data.KeyHandle, data.KeyName);
            listing.Source.Kernel.RegistryKCBRundownEnd += data => keyNames.LearnOlder(data.KeyHandle, data.KeyName);
            var reading = Task.Run(() => listing.Source.Process(), cancellationToken);
            Thread.Sleep(200);
            listing.Stop();
            reading.Wait(TimeSpan.FromSeconds(5));
        }
        catch (Exception exception) { Console.Error.WriteLine($"[warning] Writes to registry keys that are already open may be missed: {exception.Message}"); }
    }

    private void EmitRegistry(RegistryTraceData data, string action)
    {
        var eventName = data.EventName;
        var key = keyNames.Resolve(data.KeyHandle, data.KeyName);
        if (string.IsNullOrWhiteSpace(key)) return;
        var valueName = data.ValueName;
        // Values whose content matters are always reported; a later write may differ.
        if (!RegistryValueReader.IsWatched(key, valueName) && registryRepeats.IsRepeat(data.ProcessID, $"{action}|{key}|{valueName}", Timestamp(data))) return;
        var item = new TelemetryEvent
        {
            Timestamp = Timestamp(data), Category = "registry", Action = action,
            ProcessId = numbers.Of(ValidPid(data.ProcessID)), ProcessName = data.ProcessName, RegistryKey = key,
            Metadata = new() { ["value_name"] = valueName, ["etw_event"] = eventName }
        };
        if (action == "modify" && RegistryValueReader.TryRead(key, valueName) is { } written)
        {
            item.Metadata["data"] = written;
            item.Metadata["data_read_back"] = true;
        }
        Publish(item);
        // "create" is also what the kernel calls opening a key that exists; nothing starts without a value.
        if (action != "create" && IsPersistenceKey(key, valueName)) Publish(item with { EventId = Guid.NewGuid().ToString("N"), Category = "persistence" });
    }

    private void EmitNetwork(TraceEvent data, string protocol, string action) => Publish(new TelemetryEvent
    {
        Timestamp = Timestamp(data), Category = "network", Action = action,
        ProcessId = numbers.Of(ValidPid(data.ProcessID)), ProcessName = data.ProcessName, Protocol = protocol,
        LocalIp = Address(data, "saddr", "SourceAddress"), LocalPort = Integer(data, "sport", "SourcePort"),
        RemoteIp = Address(data, "daddr", "DestAddress"), RemotePort = Integer(data, "dport", "DestPort"),
        Metadata = new() { ["etw_event"] = data.EventName }
    });

    private void EmitImage(TraceEvent data)
    {
        var path = Text(data, "FileName", "ImageFileName");
        if (string.IsNullOrWhiteSpace(path)) return;
        PublishProcess(pathWait.ImageLoaded(data.ProcessID, path));
        Publish(new TelemetryEvent
        {
            Timestamp = Timestamp(data), Category = "image", Action = "load", ProcessId = numbers.Of(ValidPid(data.ProcessID)),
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
            var metadata = new Dictionary<string, object?>();
            try { metadata = (await trustInspector.InspectAsync(path, cancellationToken).ConfigureAwait(false)).ToMetadata(); }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException) { }
            Publish(new TelemetryEvent
            {
                Category = "file", Action = "hash", ProcessId = ValidPid(processId), ProcessName = processName,
                Path = path, Sha256 = Convert.ToHexString(hash).ToLowerInvariant(), Metadata = metadata,
            });
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { }
    }

    private async Task EnrichProcessAsync(string path, int processId, string? processName)
    {
        try
        {
            var result = await trustInspector.InspectAsync(path, cancellationToken).ConfigureAwait(false);
            Publish(new TelemetryEvent
            {
                Category = "process", Action = "metadata", ProcessId = processId,
                ProcessName = processName, Path = path, Metadata = result.ToMetadata(),
            });
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException) { }
    }

    private void Publish(TelemetryEvent item)
    {
        if (item.ProcessId == ownProcessId) return;
        emit(item);
        counters.Increment(item.Category);
    }

    private void LogKernelEventName(string eventName)
    {
        if (!string.IsNullOrWhiteSpace(eventName) && kernelEventNames.TryAdd(eventName, 0))
            Console.WriteLine($"[etw] kernel event: {eventName}");
    }

    private void LogDnsEvent(TraceEvent data)
    {
        var eventName = string.IsNullOrWhiteSpace(data.EventName) ? $"EventID({data.ID})" : data.EventName;
        if (dnsEventNames.TryAdd(eventName, 0))
            Console.WriteLine($"[etw] dns event: {eventName}; payloads={string.Join(',', data.PayloadNames)}");
    }

    private async Task MonitorTelemetryAsync(CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
        var ticks = 0;
        var started = Stopwatch.StartNew();
        var selfCheckComplete = false;
        try
        {
            while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
            {
                foreach (var late in pathWait.Overdue(DateTimeOffset.UtcNow)) PublishProcess(late);
                if (++ticks % 3 != 0) continue;
                var snapshot = counters.Snapshot();
                Console.WriteLine($"[telemetry] process={snapshot.Process} file={snapshot.File} registry={snapshot.Registry} network={snapshot.Network} dns={snapshot.Dns} image={snapshot.Image} persistence={snapshot.Persistence}");
                if (selfCheckComplete || started.Elapsed < TimeSpan.FromSeconds(10)) continue;
                selfCheckComplete = true;
                if (snapshot.Registry > 100 && snapshot.Process == 0)
                    Console.Error.WriteLine("[warning] ETW registry events are active but process telemetry is zero. Check kernel event matching.");
                if (snapshot.Registry > 100 && snapshot.File == 0)
                    Console.Error.WriteLine("[warning] ETW registry events are active but file telemetry is zero. Check kernel event matching.");
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    private static bool IsExecutable(string path) => new[] { ".exe", ".dll", ".sys", ".scr", ".com" }.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase);
    private static bool IsPersistenceKey(string key, string? valueName)
    {
        var path = key.Replace('/', '\\').TrimEnd('\\');
        var value = valueName ?? "";
        if (System.Text.RegularExpressions.Regex.IsMatch(path, @"\\Software\\(?:WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?(?:\\[^\\]+)?$", System.Text.RegularExpressions.RegexOptions.IgnoreCase)) return true;
        if (path.Contains(@"\Image File Execution Options\", StringComparison.OrdinalIgnoreCase) && value.Equals("Debugger", StringComparison.OrdinalIgnoreCase)) return true;
        if (path.Contains(@"\System\CurrentControlSet\Services\", StringComparison.OrdinalIgnoreCase) && new[] { "ImagePath", "ServiceDll" }.Contains(value, StringComparer.OrdinalIgnoreCase)) return true;
        return path.EndsWith(@"\Shell\Open\Command", StringComparison.OrdinalIgnoreCase)
            || value.Equals("AppInit_DLLs", StringComparison.OrdinalIgnoreCase)
            || (path.EndsWith(@"\Winlogon", StringComparison.OrdinalIgnoreCase) && new[] { "Shell", "Userinit", "Taskman" }.Contains(value, StringComparer.OrdinalIgnoreCase));
    }
    private static DateTimeOffset Timestamp(TraceEvent data) => new(data.TimeStamp.ToUniversalTime());
    private static int? ValidPid(int value) => value > 0 ? value : null;
    private static string? Text(TraceEvent data, params string[] names) => Value(data, names)?.ToString();
    private static int? Integer(TraceEvent data, params string[] names) => Value(data, names) is { } value && int.TryParse(value.ToString(), out var result) ? result : null;
    private static long? Number(TraceEvent data, params string[] names) => Value(data, names) switch
    {
        int value => (uint)value, uint value => value, long value => value, ulong value => unchecked((long)value), _ => null,
    };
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
        diagnosticsCancellation?.Cancel();
        session?.Dispose();
        try { processingTask?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        try { diagnosticsTask?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        foreach (var late in pathWait.Overdue(DateTimeOffset.MaxValue)) PublishProcess(late);
        diagnosticsCancellation?.Dispose();
    }
}

internal sealed class TelemetryCounters
{
    private long process;
    private long file;
    private long registry;
    private long network;
    private long dns;
    private long image;
    private long persistence;

    public void Increment(string category)
    {
        switch (category)
        {
            case "process": Interlocked.Increment(ref process); break;
            case "file": Interlocked.Increment(ref file); break;
            case "registry": Interlocked.Increment(ref registry); break;
            case "network": Interlocked.Increment(ref network); break;
            case "dns": Interlocked.Increment(ref dns); break;
            case "image": Interlocked.Increment(ref image); break;
            case "persistence": Interlocked.Increment(ref persistence); break;
        }
    }

    public TelemetryCounterSnapshot Snapshot() => new(
        Interlocked.Read(ref process), Interlocked.Read(ref file), Interlocked.Read(ref registry),
        Interlocked.Read(ref network), Interlocked.Read(ref dns), Interlocked.Read(ref image),
        Interlocked.Read(ref persistence));
}

internal readonly record struct TelemetryCounterSnapshot(
    long Process, long File, long Registry, long Network, long Dns, long Image, long Persistence);
