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
    {
        http = new HttpClient { BaseAddress = endpoint, Timeout = TimeSpan.FromSeconds(15) };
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
            catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
            {
                Console.Error.WriteLine($"Backend unavailable; telemetry remains buffered: {exception.Message}");
            }
            await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
        }
    }

    public async Task SendPendingAsync(CancellationToken cancellationToken)
    {
        if (!sessionStarted)
        {
            using var response = await http.PostAsJsonAsync("api/agent/sessions", session, cancellationToken);
            response.EnsureSuccessStatusCode();
            sessionStarted = true;
        }
        while (buffer.ReadPending(250) is { Count: > 0 } events)
        {
            using var response = await http.PostAsJsonAsync("api/agent/events", new { session_id = session.SessionId, events }, cancellationToken);
            response.EnsureSuccessStatusCode();
            buffer.Acknowledge(events.Count);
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
