using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace LocalRun.Agent;

internal sealed record FileTrustResult(
    bool Signed, string SignatureValid, string? SignerSubject, string? Publisher,
    string? FileCompany, string? FileDescription, string? OriginalFilename)
{
    public Dictionary<string, object?> ToMetadata() => new()
    {
        ["signed"] = Signed, ["signature_valid"] = SignatureValid,
        ["signer_subject"] = SignerSubject, ["publisher"] = Publisher,
        ["file_company"] = FileCompany, ["file_description"] = FileDescription,
        ["original_filename"] = OriginalFilename,
    };
}

internal sealed class FileTrustInspector
{
    private readonly ConcurrentDictionary<string, Lazy<Task<FileTrustResult>>> cache = new(StringComparer.OrdinalIgnoreCase);

    public Task<FileTrustResult> InspectAsync(string path, CancellationToken token)
    {
        var info = new FileInfo(path);
        var key = $"{info.FullName}|{(info.Exists ? info.LastWriteTimeUtc.Ticks : 0)}|{(info.Exists ? info.Length : 0)}";
        if (cache.Count > 4096) cache.Clear();
        return cache.GetOrAdd(key, _ => new Lazy<Task<FileTrustResult>>(
            () => Task.Run(() => Inspect(path), token), LazyThreadSafetyMode.ExecutionAndPublication)).Value;
    }

    private static FileTrustResult Inspect(string path)
    {
        var version = FileVersionInfo.GetVersionInfo(path);
        string? subject = null;
        var signed = false;
        try
        {
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
            signed = true;
            subject = certificate.Subject;
        }
        catch (CryptographicException) { }
        var signatureVerified = VerifyEmbeddedSignature(path);
        signed = signed || signatureVerified; // WinVerifyTrust also resolves catalog signatures used by Windows files.
        var valid = signatureVerified ? "true" : signed ? "unknown" : "false";
        return new FileTrustResult(
            signed, valid, subject, version.CompanyName ?? PublisherFromSubject(subject),
            version.CompanyName, version.FileDescription, version.OriginalFilename);
    }

    private static string? PublisherFromSubject(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject)) return null;
        return subject.Split(',').FirstOrDefault(value => value.TrimStart().StartsWith("CN=", StringComparison.OrdinalIgnoreCase))?.Trim()[3..];
    }

    private static bool VerifyEmbeddedSignature(string path)
    {
        var fileInfo = new WinTrustFileInfo(path);
        var data = new WinTrustData(fileInfo);
        try { return WinVerifyTrust(IntPtr.Zero, WinTrustActionGenericVerifyV2, data) == 0; }
        finally { data.Dispose(); fileInfo.Dispose(); }
    }

    private static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid actionId, WinTrustData data);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private sealed class WinTrustFileInfo : IDisposable
    {
        public uint StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>();
        public IntPtr FilePath = Marshal.StringToCoTaskMemUni("");
        public IntPtr FileHandle = IntPtr.Zero;
        public IntPtr KnownSubject = IntPtr.Zero;
        public WinTrustFileInfo(string path) { Marshal.FreeCoTaskMem(FilePath); FilePath = Marshal.StringToCoTaskMemUni(path); }
        public void Dispose() { if (FilePath != IntPtr.Zero) Marshal.FreeCoTaskMem(FilePath); FilePath = IntPtr.Zero; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private sealed class WinTrustData : IDisposable
    {
        public uint StructSize = (uint)Marshal.SizeOf<WinTrustData>();
        public IntPtr PolicyCallbackData = IntPtr.Zero;
        public IntPtr SIPClientData = IntPtr.Zero;
        public uint UIChoice = 2;
        public uint RevocationChecks = 0;
        public uint UnionChoice = 1;
        public IntPtr FileInfo;
        public uint StateAction = 0;
        public IntPtr StateData = IntPtr.Zero;
        public string? URLReference = null;
        public uint ProviderFlags = 0x00000100;
        public uint UIContext = 0;
        public WinTrustData(WinTrustFileInfo fileInfo)
        {
            FileInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, FileInfo, false);
        }
        public void Dispose() { if (FileInfo != IntPtr.Zero) Marshal.FreeCoTaskMem(FileInfo); FileInfo = IntPtr.Zero; }
    }
}
