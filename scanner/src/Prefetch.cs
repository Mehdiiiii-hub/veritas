using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace Veritas.Scanner;

internal sealed class PrefetchEntry
{
    /// <summary>Prefetch file name, e.g. SUSANO.EXE-1A2B3C4D.pf</summary>
    public string Name { get; set; } = "";
    public DateTime LastWrite { get; set; }
    /// <summary>Executable name stored inside the file.</summary>
    public string? Exe { get; set; }
    /// <summary>Full path of the executable (drive letter when the volume is still there).</summary>
    public string? Path { get; set; }
    public int RunCount { get; set; }
    /// <summary>Up to 8 last run times, most recent first.</summary>
    public List<DateTime> LastRuns { get; set; } = new();
    /// <summary>The program was started from a volume that is no longer on this PC (USB key, other disk).</summary>
    public bool FromMissingVolume { get; set; }
    /// <summary>Files it loaded outside Windows and Program Files (DLLs, configs…). Capped.</summary>
    public List<string> Loaded { get; set; } = new();
}

/// <summary>
/// Full Prefetch parsing (Windows 8 to 11): run count, the 8 last runs, the real path of the program
/// and every file it loaded. Windows writes it by itself at each launch, and cleaners often forget it.
/// </summary>
internal static unsafe partial class Prefetch
{
    private const ushort CompressionFormatXpressHuff = 4;

    [DllImport("ntdll.dll")]
    private static extern int RtlGetCompressionWorkSpaceSize(ushort format, out uint bufferWorkSpaceSize, out uint fragmentWorkSpaceSize);

    [DllImport("ntdll.dll")]
    private static extern int RtlDecompressBufferEx(ushort format, byte* uncompressed, uint uncompressedSize,
        byte* compressed, uint compressedSize, out uint finalUncompressedSize, byte* workSpace);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationW(string rootPathName, char* volumeName, uint volumeNameSize,
        out uint serialNumber, out uint maxComponentLength, out uint fileSystemFlags, char* fileSystemName, uint fileSystemNameSize);

    /// <summary>Win10+ files start with MAM\x04 + uncompressed size, then Xpress Huffman data.</summary>
    public static byte[]? Decompress(byte[] raw)
    {
        if (raw.Length < 8) return null;
        if (raw[0] != 'M' || raw[1] != 'A' || raw[2] != 'M') return raw; // Windows 8: not compressed
        uint size = BitConverter.ToUInt32(raw, 4);
        if (size == 0 || size > 64 * 1024 * 1024) return null;
        if (RtlGetCompressionWorkSpaceSize(CompressionFormatXpressHuff, out uint workSize, out _) != 0) return null;
        var output = new byte[size];
        var work = new byte[workSize];
        fixed (byte* o = output, c = raw, w = work)
        {
            int status = RtlDecompressBufferEx(CompressionFormatXpressHuff, o, size, c + 8, (uint)(raw.Length - 8), out uint final, w);
            if (status != 0) return null;
            return final == size ? output : output.AsSpan(0, (int)final).ToArray();
        }
    }

    [GeneratedRegex(@"^\\VOLUME\{(?<id>[0-9a-f]+)-(?<serial>[0-9a-f]{8})\}", RegexOptions.IgnoreCase)]
    private static partial Regex VolumePrefix();

    /// <summary>
    /// Parses a decompressed SCCA file (versions 26 and 30). <paramref name="volumes"/> maps volume serial numbers
    /// present on this PC to their drive letter (C:, D:…).
    /// </summary>
    public static PrefetchEntry? Parse(byte[] d, string fileName, IReadOnlyDictionary<uint, string> volumes)
    {
        if (d.Length < 0xD4 || d[4] != 'S' || d[5] != 'C' || d[6] != 'C' || d[7] != 'A') return null;
        uint version = BitConverter.ToUInt32(d, 0);
        if (version != 26 && version != 30 && version != 31) return null;

        var entry = new PrefetchEntry { Name = fileName };
        entry.Exe = Encoding.Unicode.GetString(d, 0x10, 60).Split('\0')[0];

        uint metricsOffset = BitConverter.ToUInt32(d, 0x54);
        int runCountOffset = version >= 30 && metricsOffset == 0x128 ? 0xC8 : 0xD0;
        entry.RunCount = BitConverter.ToInt32(d, runCountOffset);
        for (int i = 0; i < 8; i++)
        {
            long ft = BitConverter.ToInt64(d, 0x80 + i * 8);
            if (ft <= 0) continue;
            try { entry.LastRuns.Add(DateTime.FromFileTimeUtc(ft)); } catch { }
        }
        entry.LastRuns = entry.LastRuns.OrderByDescending(t => t).ToList();

        int namesOffset = BitConverter.ToInt32(d, 0x64), namesSize = BitConverter.ToInt32(d, 0x68);
        if (namesOffset <= 0 || namesSize <= 0 || namesOffset + namesSize > d.Length) return entry;
        var files = Encoding.Unicode.GetString(d, namesOffset, namesSize).Split('\0', StringSplitOptions.RemoveEmptyEntries);

        string exeUpper = (entry.Exe ?? "").ToUpperInvariant();
        foreach (var raw in files)
        {
            string path = Translate(raw, volumes, out bool missing);
            if (entry.Path is null && exeUpper.Length > 0 && raw.EndsWith("\\" + exeUpper, StringComparison.OrdinalIgnoreCase))
            {
                entry.Path = path;
                entry.FromMissingVolume = missing;
                continue;
            }
            if (entry.Loaded.Count < 40 && IsWorthKeeping(path, missing)) entry.Loaded.Add(path);
        }
        return entry;
    }

    /// <summary>\VOLUME{01d9...-A1B2C3D4}\USERS\X\A.DLL -> D:\USERS\X\A.DLL when that volume is still here.</summary>
    public static string Translate(string raw, IReadOnlyDictionary<uint, string> volumes, out bool missing)
    {
        missing = false;
        var m = VolumePrefix().Match(raw);
        if (!m.Success) return raw;
        uint serial = Convert.ToUInt32(m.Groups["serial"].Value, 16);
        if (volumes.TryGetValue(serial, out var letter)) return letter + raw[m.Length..];
        missing = true;
        return raw;
    }

    private static bool IsWorthKeeping(string path, bool missing)
    {
        if (missing) return true;
        string p = path.ToUpperInvariant();
        if (p.Contains(@"\WINDOWS\") || p.Contains(@"\PROGRAM FILES") || p.Contains(@"\PROGRAMDATA\MICROSOFT\")) return false;
        return p.EndsWith(".DLL") || p.EndsWith(".EXE") || p.EndsWith(".SYS") || p.EndsWith(".ASI") || p.EndsWith(".LUA")
               || p.EndsWith(".BAT") || p.EndsWith(".PS1") || p.EndsWith(".INI") || p.EndsWith(".JSON") || p.EndsWith(".TXT");
    }

    /// <summary>Serial numbers of the volumes mounted now.</summary>
    public static Dictionary<uint, string> CurrentVolumes()
    {
        var map = new Dictionary<uint, string>();
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (GetVolumeInformationW(drive.Name, null, 0, out uint serial, out _, out _, null, 0))
                    map.TryAdd(serial, drive.Name.TrimEnd('\\'));
            }
            catch { }
        }
        return map;
    }

    public static List<PrefetchEntry> ReadAll(List<string> errors)
    {
        string dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        var list = new List<PrefetchEntry>();
        if (!Directory.Exists(dir)) return list;
        var volumes = CurrentVolumes();
        int failed = 0;
        foreach (var file in new DirectoryInfo(dir).EnumerateFiles("*.pf"))
        {
            PrefetchEntry? entry = null;
            try
            {
                var data = Decompress(File.ReadAllBytes(file.FullName));
                if (data is not null) entry = Parse(data, file.Name, volumes);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            if (entry is null) { failed++; entry = new PrefetchEntry { Name = file.Name }; }
            entry.LastWrite = file.LastWriteTimeUtc;
            list.Add(entry);
        }
        if (failed > 0 && failed == list.Count) errors.Add("Prefetch : fichiers illisibles (format inconnu)");
        return list.OrderByDescending(e => e.LastRuns.FirstOrDefault(e.LastWrite)).ToList();
    }
}
