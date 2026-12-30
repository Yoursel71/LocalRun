using System.Runtime.InteropServices;
using System.Text;

namespace LocalRun.Runner;

/// <summary>What the runner learned about the computer it was started on.</summary>
internal sealed record Surroundings(string? Marker, string? SmbiosSerial, IReadOnlyList<string> RunDiscs);

/// <summary>
/// The runner opens files, so it must be useless anywhere but in the LocalRun virtual
/// machine. Three independent things have to agree: a marker written while the image was
/// built, the serial number that LocalRun gives the virtual hardware, and exactly one
/// read-only disc made for this run. A normal computer has none of them.
/// </summary>
internal static class GuestGate
{
    public const string MarkerPath = @"C:\ProgramData\LocalRun\guest.marker";
    public const string SerialPrefix = "LOCALRUN-GUEST-";
    public const string DiscLabel = "LOCALRUN_RUN";

    /// <summary>Null when every condition holds, otherwise the reason for refusing.</summary>
    public static string? Refusal(Surroundings found)
    {
        var serial = found.SmbiosSerial?.Trim();
        if (string.IsNullOrEmpty(serial) || !serial.StartsWith(SerialPrefix, StringComparison.Ordinal) || serial.Length < SerialPrefix.Length + 16)
            return "This computer is not the LocalRun virtual machine.";
        if (found.Marker is null) return "The marker of the LocalRun image is missing.";
        if (!string.Equals(found.Marker.Trim(), serial, StringComparison.Ordinal)) return "The marker does not belong to this virtual machine.";
        return found.RunDiscs.Count switch
        {
            1 => null,
            0 => "No LocalRun disc is attached.",
            _ => "More than one LocalRun disc is attached.",
        };
    }

    public static Surroundings Look()
    {
        string? marker = null;
        try { if (File.Exists(MarkerPath)) marker = File.ReadAllText(MarkerPath); }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { }
        var discs = new List<string>();
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (drive.DriveType == DriveType.CDRom && drive.IsReady && drive.VolumeLabel == DiscLabel && File.Exists(Path.Combine(drive.Name, "run.json")))
                    discs.Add(drive.Name);
            }
            catch (IOException) { }
        }
        return new Surroundings(marker, Smbios.ReadSerial(), discs);
    }
}

/// <summary>Reads the system serial number from the firmware tables.</summary>
internal static class Smbios
{
    private const uint RawSmbios = 0x52534D42; // 'RSMB'

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetSystemFirmwareTable(uint provider, uint table, byte[]? buffer, uint size);

    public static string? ReadSerial()
    {
        try
        {
            var size = GetSystemFirmwareTable(RawSmbios, 0, null, 0);
            if (size == 0) return null;
            var buffer = new byte[size];
            // The first eight bytes describe the table; the structures follow.
            return GetSystemFirmwareTable(RawSmbios, 0, buffer, size) == size && size > 8 ? ParseSerial(buffer.AsSpan(8)) : null;
        }
        catch (Exception exception) when (exception is DllNotFoundException or EntryPointNotFoundException) { return null; }
    }

    /// <summary>Serial number of the type 1 (System Information) structure.</summary>
    internal static string? ParseSerial(ReadOnlySpan<byte> table)
    {
        while (table.Length >= 4)
        {
            int type = table[0], length = table[1];
            if (length < 4 || length > table.Length) return null;
            var strings = table[length..];
            var end = 0;
            while (end + 1 < strings.Length && (strings[end] != 0 || strings[end + 1] != 0)) end++;
            if (end + 1 >= strings.Length) return null;
            if (type == 1 && length > 7)
            {
                int wanted = table[7];
                if (wanted == 0) return null;
                var parts = Encoding.ASCII.GetString(strings[..end]).Split('\0');
                return wanted <= parts.Length ? parts[wanted - 1] : null;
            }
            if (type == 127) return null;
            table = strings[(end + 2)..];
        }
        return null;
    }
}
