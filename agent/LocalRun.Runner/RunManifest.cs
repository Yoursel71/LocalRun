using System.Security.Cryptography;
using System.Text.Json;

namespace LocalRun.Runner;

/// <summary>run.json on the disc that LocalRun makes for one run.</summary>
internal sealed record RunManifest(
    int Version, string Kind, string RunId, string SessionId, string Token, string Endpoint,
    string? FileName, string? Sha256, int Duration, string? LanGateway)
{
    public static readonly IReadOnlySet<string> AllowedTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".msi", ".bat", ".cmd", ".ps1", ".js", ".vbs", ".lnk", ".docx", ".xlsx", ".pdf", ".zip" };

    public bool IsAnalysis => Kind == "analysis";

    public static RunManifest Parse(string json)
    {
        var manifest = JsonSerializer.Deserialize<RunManifest>(json, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower })
            ?? throw new InvalidDataException("run.json is empty.");
        if (manifest.Version != 1) throw new InvalidDataException("run.json was made by another version of LocalRun.");
        if (!Guid.TryParse(manifest.RunId, out _) || !Guid.TryParse(manifest.SessionId, out _) || string.IsNullOrEmpty(manifest.Token))
            throw new InvalidDataException("run.json is incomplete.");
        if (manifest.Endpoint != "http://10.10.10.1:8000/") throw new InvalidDataException("run.json names an unexpected address.");
        if (manifest.Kind is not ("analysis" or "self_test")) throw new InvalidDataException("run.json names an unknown kind of run.");
        if (manifest.IsAnalysis) _ = manifest.SafeFileName();
        return manifest;
    }

    /// <summary>The original name, only if it is a plain file name of an allowed type.</summary>
    public string SafeFileName()
    {
        var name = FileName ?? "";
        if (name.Length is 0 or > 150 || name != name.Trim(' ', '.') || name.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) >= 0 || name.Any(char.IsControl))
            throw new InvalidDataException("The file name in run.json is not acceptable.");
        var dot = name.LastIndexOf('.');
        if (dot < 0 || !AllowedTypes.Contains(name[dot..])) throw new InvalidDataException("This type of file is not supported.");
        return name;
    }

    public static bool Matches(byte[] content, string? sha256) =>
        sha256 is not null && Convert.ToHexString(SHA256.HashData(content)).Equals(sha256, StringComparison.OrdinalIgnoreCase);
}
