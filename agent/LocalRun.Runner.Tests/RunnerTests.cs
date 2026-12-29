using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using LocalRun.Runner;
using Xunit;

namespace LocalRun.Runner.Tests;

public sealed class RunnerTests
{
    private const string Serial = "LOCALRUN-GUEST-0123456789abcdef";
    private static readonly string[] OneDisc = [@"D:\"];

    [Fact]
    public void OnlyTheVirtualMachineWithItsDiscIsAccepted() => Assert.Null(GuestGate.Refusal(new(Serial + "\r\n", Serial, OneDisc)));

    public static TheoryData<string?, string?, int> Refused => new()
    {
        { null, null, 0 },                                     // a normal computer
        { null, "To Be Filled By O.E.M.", 1 },                 // ... with a LocalRun disc inserted
        { Serial, "To Be Filled By O.E.M.", 1 },               // ... and a copied marker
        { Serial, null, 1 },
        { null, Serial, 1 },                                   // the virtual hardware without the image
        { "", Serial, 1 },
        { "LOCALRUN-GUEST-ffffffffffffffff", Serial, 1 },      // another image
        { "LOCALRUN-GUEST-", "LOCALRUN-GUEST-", 1 },           // an empty identity matches nothing
        { Serial, Serial, 0 },                                 // no disc
        { Serial, Serial, 2 },
    };

    [Theory, MemberData(nameof(Refused))]
    public void EverythingElseIsRefused(string? marker, string? serial, int discs) =>
        Assert.NotNull(GuestGate.Refusal(new(marker, serial, Enumerable.Repeat(@"D:\", discs).ToArray())));

    [Fact]
    public async Task StartingItHereRefusesWithoutDoingAnything()
    {
        // This computer is not the virtual machine, whatever is asked for.
        foreach (var arguments in new[] { Array.Empty<string>(), ["open"], ["capture"], ["open", "--force"] })
            Assert.Equal(2, await Program.Main(arguments));
    }

    private static byte[] Structure(byte type, byte[] body, params string[] strings) =>
        [type, (byte)(4 + body.Length), 0, 0, .. body, .. Encoding.ASCII.GetBytes(strings.Length == 0 ? "\0" : string.Join('\0', strings) + "\0"), 0];

    [Fact]
    public void SerialIsReadFromTheSystemStructure()
    {
        byte[] table = [.. Structure(0, [1, 2], "BIOS vendor", "1.0"), .. Structure(1, [1, 2, 0, 3, 9, 9], "QEMU", "PC", Serial), .. Structure(127, [])];
        Assert.Equal(Serial, Smbios.ParseSerial(table));
        Assert.Null(Smbios.ParseSerial([.. Structure(1, [1, 2, 0, 0], "QEMU")])); // no serial given
        Assert.Null(Smbios.ParseSerial([.. Structure(1, [1, 2, 0, 9], "QEMU")])); // points past the strings
        Assert.Null(Smbios.ParseSerial([.. Structure(127, [])]));
        Assert.Null(Smbios.ParseSerial([1, 200, 0, 0]));
        Assert.Null(Smbios.ParseSerial([]));
    }

    private static string Manifest(string name = "fatura.pdf.exe", string endpoint = "http://10.10.10.1:8000/", string kind = "analysis", int version = 1) =>
        $$"""{"version":{{version}},"kind":"{{kind}}","run_id":"{{Guid.Empty}}","session_id":"{{Guid.Empty}}","token":"t","endpoint":"{{endpoint}}","file_name":"{{name}}","sha256":"ab","duration":60,"lan_gateway":null}""";

    [Fact]
    public void ManifestKeepsTheOriginalName()
    {
        var manifest = RunManifest.Parse(Manifest());
        Assert.True(manifest.IsAnalysis);
        Assert.Equal("fatura.pdf.exe", manifest.SafeFileName());
        Assert.False(RunManifest.Parse(Manifest(kind: "self_test")).IsAnalysis);
    }

    [Theory]
    [InlineData(@"..\\..\\Windows\\x.exe")]
    [InlineData("C:x.exe")]
    [InlineData("x.exe:stream")]
    [InlineData("x.scr")]
    [InlineData("x.exe ")]
    [InlineData("x")]
    [InlineData("")]
    public void ManifestRejectsOtherNames(string name) => Assert.Throws<InvalidDataException>(() => RunManifest.Parse(Manifest(name)));

    [Fact]
    public void ManifestRejectsOtherAddressesKindsAndVersions()
    {
        Assert.Throws<InvalidDataException>(() => RunManifest.Parse(Manifest(endpoint: "http://203.0.113.9/")));
        Assert.Throws<InvalidDataException>(() => RunManifest.Parse(Manifest(kind: "other")));
        Assert.Throws<InvalidDataException>(() => RunManifest.Parse(Manifest(version: 2)));
    }

    [Fact]
    public void OnlyTheSubmittedFileIsOpened()
    {
        var content = Encoding.ASCII.GetBytes("abc");
        Assert.True(RunManifest.Matches(content, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        Assert.False(RunManifest.Matches(content, "00"));
        Assert.False(RunManifest.Matches(content, null));
    }

    [Fact]
    public void FilesAreOpenedTheWayADoubleClickDoes()
    {
        ProcessStartInfo program = Program.OpenCommand(@"C:\Users\labuser\Downloads\a.pdf");
        Assert.True(program.UseShellExecute);
        Assert.Equal(@"C:\Users\labuser\Downloads", program.WorkingDirectory);
        Assert.Equal("", program.Verb); // never "runas"
        Assert.Equal("powershell.exe", Program.OpenCommand(@"C:\Users\labuser\Downloads\a.PS1").FileName);
    }

    [Fact]
    public async Task ProbeTellsAnOpenPortFromAClosedOne()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Assert.True((await IsolationProbe.Tcp("x", "127.0.0.1", port)).Reachable);
        listener.Stop();
        Assert.False((await IsolationProbe.Tcp("x", "127.0.0.1", port)).Reachable);
    }

    private sealed class Recorder : HttpMessageHandler
    {
        public readonly List<string> Calls = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellation);
            Calls.Add($"{request.Method} {request.RequestUri!.AbsolutePath} {request.Headers.GetValues("X-LocalRun-Token").Single()} {body}");
            return new(HttpStatusCode.OK) { Content = new StringContent("""{"launch":true,"capture":true,"stop":false}""", Encoding.UTF8, "application/json") };
        }
    }

    [Fact]
    public async Task HostCallsUseTheNamesTheBackendExpects()
    {
        var recorder = new Recorder();
        using var host = new HostClient(RunManifest.Parse(Manifest()), recorder);
        Assert.Equal(new HostState(true, true, false), await host.StateAsync());
        await host.ReportIsolationAsync([new("internet", false, null, "No answer")]);
        await host.ReportLaunchedAsync(42);
        await host.ReportLaunchedAsync(null);
        var path = $"/api/agent/runs/{Guid.Empty}";
        Assert.StartsWith($"GET {path} t", recorder.Calls[0]);
        Assert.Contains("""{"checks":[{"name":"internet","reachable":false,"status":null,"detail":"No answer"}],"hostname":""", recorder.Calls[1]);
        Assert.Contains("\"os_build\":", recorder.Calls[1]);
        Assert.Equal($$"""POST {{path}}/launched t {"pid":42}""", recorder.Calls[2]);
        Assert.Equal($$"""POST {{path}}/launched t {"pid":null}""", recorder.Calls[3]);
    }
}
