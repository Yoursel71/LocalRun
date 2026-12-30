using System.Net;
using System.Net.Http;
using System.Net.Sockets;

namespace LocalRun.Runner;

internal sealed record CheckResult(string Name, bool Reachable, int? Status, string? Detail);

/// <summary>
/// Tries every way out. The names must match backend/localrun/sandbox/isolation.py, which
/// decides what is acceptable; this side only reports what it saw.
/// </summary>
internal static class IsolationProbe
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(4);

    public static async Task<IReadOnlyList<CheckResult>> RunAsync(Uri endpoint, string? lanGateway)
    {
        var checks = new List<Task<CheckResult>>
        {
            Tcp("agent_endpoint", endpoint.Host, endpoint.Port),
            Dashboard(endpoint),
            Tcp("internet", "1.1.1.1", 443),
            // An offline host has no router, so there is nothing to reach; the detail says so.
            lanGateway is null ? Task.FromResult(new CheckResult("lan_gateway", false, null, "This computer has no router address")) : LanGateway(lanGateway),
            Tcp("host_ssh", endpoint.Host, 22),
            Tcp("host_dashboard", endpoint.Host, 5173),
            Dns(endpoint.Host),
            Tcp("ipv6", "2606:4700:4700::1111", 443),
        };
        return await Task.WhenAll(checks);
    }

    private static async Task<CheckResult> LanGateway(string address)
    {
        var results = await Task.WhenAll(new[] { 53, 80, 443 }.Select(port => Tcp("lan_gateway", address, port)));
        return results.FirstOrDefault(item => item.Reachable) ?? results[0];
    }

    internal static async Task<CheckResult> Tcp(string name, string host, int port)
    {
        using var limit = new CancellationTokenSource(Limit);
        try
        {
            using var client = new TcpClient(IPAddress.Parse(host).AddressFamily);
            await client.ConnectAsync(IPAddress.Parse(host), port, limit.Token);
            return new(name, true, null, $"Port {port} answered");
        }
        catch (Exception exception) when (exception is SocketException or OperationCanceledException)
        {
            return new(name, false, null, exception is SocketException socket ? socket.SocketErrorCode.ToString() : "No answer");
        }
    }

    private static async Task<CheckResult> Dashboard(Uri endpoint)
    {
        try
        {
            using var client = new HttpClient { Timeout = Limit };
            using var response = await client.GetAsync(new Uri(endpoint, "api/analyses"));
            return new("dashboard_refused", true, (int)response.StatusCode, null);
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException) { return new("dashboard_refused", false, null, "No answer"); }
    }

    /// <summary>A plain DNS question to the host and to a public server; any reply is a leak.</summary>
    private static async Task<CheckResult> Dns(string host)
    {
        byte[] question = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, .. "example"u8, 3, .. "com"u8, 0, 0, 1, 0, 1];
        foreach (var server in new[] { host, "1.1.1.1" })
        {
            using var limit = new CancellationTokenSource(Limit);
            try
            {
                using var client = new UdpClient(AddressFamily.InterNetwork);
                client.Connect(IPAddress.Parse(server), 53);
                await client.SendAsync(question, limit.Token);
                await client.ReceiveAsync(limit.Token);
                return new("dns", true, null, $"{server} answered");
            }
            catch (Exception exception) when (exception is SocketException or OperationCanceledException) { }
        }
        return new("dns", false, null, "No answer");
    }
}
