using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;

namespace LocalRun.Runner;

internal sealed record HostState(bool Launch, bool Capture, bool Stop);

/// <summary>The four things the runner may tell LocalRun, and the one it may ask.</summary>
internal sealed class HostClient : IDisposable
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private readonly HttpClient client;
    private readonly string path;

    public HostClient(RunManifest manifest, HttpMessageHandler? handler = null)
    {
        client = new HttpClient(handler ?? new HttpClientHandler()) { BaseAddress = new Uri(manifest.Endpoint), Timeout = TimeSpan.FromSeconds(10) };
        client.DefaultRequestHeaders.Add("X-LocalRun-Token", manifest.Token);
        path = $"api/agent/runs/{manifest.RunId}";
    }

    public async Task<HostState> StateAsync() => await client.GetFromJsonAsync<HostState>(path, Json) ?? new(false, false, true);

    public Task ReportIsolationAsync(IReadOnlyList<CheckResult> checks) => PostAsync("isolation", new
    {
        Checks = checks, Hostname = Environment.MachineName, OsName = "Windows", OsBuild = Environment.OSVersion.Version.ToString(),
    });

    public Task ReportLaunchedAsync(int? pid) => PostAsync("launched", new { Pid = pid });
    public Task ReportFailedAsync(string message) => PostAsync("failed", new { Message = message.Length > 500 ? message[..500] : message });
    public Task ReportFinishedAsync() => PostAsync("finished", new { });

    private async Task PostAsync(string action, object body)
    {
        using var response = await client.PostAsJsonAsync($"{path}/{action}", body, Json);
        response.EnsureSuccessStatusCode();
    }

    public void Dispose() => client.Dispose();
}
