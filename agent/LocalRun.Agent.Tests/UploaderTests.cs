using System.Net;
using LocalRun.Agent;
using Xunit;

namespace LocalRun.Agent.Tests;

public sealed class UploaderTests
{
    [Fact]
    public async Task PopulatedBufferPostsEventsAndAdvancesOffset()
    {
        var directory = TemporaryDirectory();
        try
        {
            const string sessionId = "11111111-1111-1111-1111-111111111111";
            using var buffer = new DurableEventBuffer(directory, sessionId);
            for (var index = 0; index < 501; index++)
                buffer.Append(new TelemetryEvent { Category = "process", Action = "create", ProcessId = index + 1 });
            var handler = new RecordingHandler(HttpStatusCode.OK);
            using var client = new BackendClient(
                new Uri("http://localrun.test/"), null,
                new SessionDescriptor(sessionId, "test", "LAB", "test", DateTimeOffset.UtcNow),
                buffer, handler);

            await client.SendPendingAsync(CancellationToken.None);

            Assert.Equal(
                new[] { "/api/agent/sessions", "/api/agent/events", "/api/agent/events", "/api/agent/events" },
                handler.Paths);
            Assert.Equal("501", File.ReadAllText(Path.Combine(directory, "events.offset")));
            Assert.Empty(buffer.ReadPending(250));
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public async Task FailedEventPostDoesNotAcknowledgeBuffer()
    {
        var directory = TemporaryDirectory();
        try
        {
            const string sessionId = "22222222-2222-2222-2222-222222222222";
            using var buffer = new DurableEventBuffer(directory, sessionId);
            buffer.Append(new TelemetryEvent { Category = "registry", Action = "modify", RegistryKey = @"HKCU\Software\Test" });
            var handler = new RecordingHandler(HttpStatusCode.InternalServerError, failEventsOnly: true);
            using var client = new BackendClient(
                new Uri("http://localrun.test/"), null,
                new SessionDescriptor(sessionId, "test", "LAB", "test", DateTimeOffset.UtcNow),
                buffer, handler);

            await Assert.ThrowsAsync<HttpRequestException>(() => client.SendPendingAsync(CancellationToken.None));

            Assert.False(File.Exists(Path.Combine(directory, "events.offset")));
            Assert.Single(buffer.ReadPending(250));
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    private static string TemporaryDirectory()
    {
        var path = Path.Combine(Path.GetTempPath(), $"localrun-uploader-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private sealed class RecordingHandler(HttpStatusCode status, bool failEventsOnly = false) : HttpMessageHandler
    {
        public List<string> Paths { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            Paths.Add(path);
            var responseStatus = failEventsOnly && path == "/api/agent/events" ? status : HttpStatusCode.OK;
            return Task.FromResult(new HttpResponseMessage(responseStatus));
        }
    }
}
