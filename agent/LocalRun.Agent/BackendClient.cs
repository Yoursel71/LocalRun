using System.Net.Http.Json;
using System.Text.Json;

namespace LocalRun.Agent;

internal sealed class BackendClient : IDisposable
{
    private readonly HttpClient http;
    private readonly SessionDescriptor session;
    private readonly DurableEventBuffer buffer;
    private bool sessionStarted;

    public BackendClient(Uri endpoint, string? token, SessionDescriptor session, DurableEventBuffer buffer)
        : this(endpoint, token, session, buffer, new HttpClientHandler()) { }

    internal BackendClient(Uri endpoint, string? token, SessionDescriptor session, DurableEventBuffer buffer, HttpMessageHandler handler)
    {
        http = new HttpClient(handler) { BaseAddress = endpoint, Timeout = TimeSpan.FromSeconds(15) };
        if (!string.IsNullOrWhiteSpace(token)) http.DefaultRequestHeaders.Add("X-LocalRun-Token", token);
        this.session = session;
        this.buffer = buffer;
    }

    public async Task PumpAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await SendPendingAsync(cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception exception)
            {
                Console.Error.WriteLine(
                    $"[uploader] {exception.GetType().FullName}: {exception.Message}{Environment.NewLine}{exception.StackTrace}");
            }
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
        }
    }

    public async Task SendPendingAsync(CancellationToken cancellationToken)
    {
        if (!sessionStarted)
        {
            using var response = await http.PostAsJsonAsync("api/agent/sessions", session, cancellationToken);
            Console.WriteLine($"[uploader] session response: {(int)response.StatusCode} {response.StatusCode}");
            response.EnsureSuccessStatusCode();
            sessionStarted = true;
            Console.WriteLine($"[uploader] session created: {session.SessionId}");
        }
        while (buffer.ReadPending(250) is { Count: > 0 } events)
        {
            Console.WriteLine($"[uploader] pending batch: {events.Count}");
            Console.WriteLine($"[uploader] POST api/agent/events ({events.Count} events)");
            using var response = await http.PostAsJsonAsync("api/agent/events", new { session_id = session.SessionId, events }, cancellationToken);
            Console.WriteLine($"[uploader] event response: {(int)response.StatusCode} {response.StatusCode}");
            response.EnsureSuccessStatusCode();
            buffer.Acknowledge(events.Count);
            Console.WriteLine($"[uploader] acknowledged: {events.Count}");
        }
    }

    public async Task StopSessionAsync(CancellationToken cancellationToken)
    {
        await SendPendingAsync(cancellationToken);
        using var response = await http.PostAsJsonAsync(
            $"api/agent/sessions/{session.SessionId}/stop", new { stopped_at = DateTimeOffset.UtcNow }, cancellationToken);
        response.EnsureSuccessStatusCode();
    }

    public void Dispose() => http.Dispose();
}
