using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Veritas.Scanner;

internal sealed class AmcacheEntry
{
    public string Path { get; set; } = "";
    /// <summary>SHA-1 of the file as Windows computed it when it first saw the program.</summary>
    public string? Sha1 { get; set; }
    public long? Size { get; set; }
    /// <summary>PE compile date.</summary>
    public DateTime? Compiled { get; set; }
    public string? Publisher { get; set; }
    public string? Product { get; set; }
    /// <summary>When Windows recorded it (last write of the registry key).</summary>
    public DateTime? Recorded { get; set; }
    public bool? Exists { get; set; }
}

/// <summary>
/// Amcache.hve: Windows keeps the path and the SHA-1 of the programs it sees run or installed,
/// and keeps them after the file is deleted. The hive is locked, so it is copied through a shadow copy
/// (esentutl /vss) and opened as a private app hive.
/// </summary>
internal static class Amcache
{
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegLoadAppKeyW(string file, out SafeRegistryHandle key, int samDesired, int options, int reserved);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegQueryInfoKeyW(SafeRegistryHandle key, nint cls, nint clsLen, nint reserved, nint subKeys,
        nint maxSubKeyLen, nint maxClassLen, nint values, nint maxValueNameLen, nint maxValueLen, nint securityDescriptor, out long lastWriteTime);

    private const int KeyRead = 0x20019;

    public static List<AmcacheEntry> Read(List<string> errors)
    {
        string source = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"appcompat\Programs\Amcache.hve");
        if (!File.Exists(source)) { errors.Add("Amcache : fichier absent (supprimé ?)"); return new(); }

        string dir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "veritas-amcache-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        try
        {
            string copy = System.IO.Path.Combine(dir, "Amcache.hve");
            foreach (var suffix in new[] { "", ".LOG1", ".LOG2" })
            {
                if (!File.Exists(source + suffix)) continue;
                if (!CopyLocked(source + suffix, copy + suffix) && suffix == "")
                {
                    errors.Add("Amcache : copie impossible (service de clichés instantanés indisponible ?)");
                    return new();
                }
            }
            int status = RegLoadAppKeyW(copy, out var handle, KeyRead, 1 /* REG_PROCESS_APPKEY */, 0);
            if (status != 0) { errors.Add($"Amcache : ouverture impossible (Win32 {status})"); return new(); }
            using (handle)
            using (var root = RegistryKey.FromHandle(handle))
                return ReadInventory(root);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* the hive may still be mapped for a moment */ }
        }
    }

    private static bool CopyLocked(string from, string to)
    {
        try { File.Copy(from, to, true); return true; } catch (IOException) { } catch (UnauthorizedAccessException) { }
        try
        {
            string esentutl = System.IO.Path.Combine(Environment.SystemDirectory, "esentutl.exe");
            var psi = new ProcessStartInfo(esentutl, $"/y \"{from}\" /vss /d \"{to}\"")
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            };
            using var process = Process.Start(psi);
            if (process is null) return false;
            process.StandardOutput.ReadToEnd();
            if (!process.WaitForExit(90_000)) { try { process.Kill(); } catch { } return false; }
            return process.ExitCode == 0 && File.Exists(to);
        }
        catch { return false; }
    }

    private static List<AmcacheEntry> ReadInventory(RegistryKey root)
    {
        var list = new List<AmcacheEntry>();
        using var inventory = root.OpenSubKey(@"Root\InventoryApplicationFile");
        if (inventory is null) return list;
        foreach (var name in inventory.GetSubKeyNames())
        {
            using var key = inventory.OpenSubKey(name);
            if (key is null) continue;
            var entry = FromValues(key.GetValue("LowerCaseLongPath") as string, key.GetValue("FileId") as string,
                key.GetValue("Size"), key.GetValue("LinkDate") as string, key.GetValue("Publisher") as string, key.GetValue("ProductName") as string);
            if (entry is null) continue;
            if (RegQueryInfoKeyW(key.Handle, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, out long ft) == 0 && ft > 0)
                entry.Recorded = DateTime.FromFileTimeUtc(ft);
            list.Add(entry);
        }
        return list;
    }

    /// <summary>Builds an entry from the raw Amcache values (pure, tested).</summary>
    public static AmcacheEntry? FromValues(string? path, string? fileId, object? size, string? linkDate, string? publisher, string? product)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        string? sha1 = null;
        if (fileId is { Length: 44 } && fileId.StartsWith("0000")) sha1 = fileId[4..].ToLowerInvariant();
        else if (fileId is { Length: 40 }) sha1 = fileId.ToLowerInvariant();
        DateTime? compiled = null;
        if (DateTime.TryParseExact(linkDate, "MM/dd/yyyy HH:mm:ss", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d)) compiled = d;
        return new AmcacheEntry
        {
            Path = path,
            Sha1 = sha1,
            Size = size switch { long l => l, int i => i, string s when long.TryParse(s, out var v) => v, _ => null },
            Compiled = compiled,
            Publisher = string.IsNullOrWhiteSpace(publisher) ? null : publisher,
            Product = string.IsNullOrWhiteSpace(product) ? null : product,
        };
    }
}
