using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace Veritas.Scanner;

internal sealed class FirmwareBootEntry
{
    /// <summary>Boot0000, Boot0001…</summary>
    public string Id { get; set; } = "";
    public string Description { get; set; } = "";
    /// <summary>EFI file the entry starts, e.g. \EFI\Microsoft\Boot\bootmgfw.efi (null for firmware apps / network boot).</summary>
    public string? Path { get; set; }
    public bool Active { get; set; }
    /// <summary>Position in BootOrder (0 = started first), -1 if not in the order.</summary>
    public int Order { get; set; } = -1;
}

internal sealed class BcdEntry
{
    public string Description { get; set; } = "";
    public string? ApplicationPath { get; set; }
}

internal sealed class EfiFile
{
    public string Path { get; set; } = "";
    public bool Signed { get; set; }
    public DateTime? Modified { get; set; }
}

/// <summary>
/// The boot chain, where EFI cheats hide before Windows starts: UEFI firmware boot entries (NVRAM),
/// Windows boot entries (BCD) and the .efi files of the EFI system partition.
/// </summary>
internal static unsafe class BootChain
{
    private const string EfiGlobal = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
    public const string WindowsBootManager = @"\EFI\Microsoft\Boot\bootmgfw.efi";

    // ------------------------------------------------------------------ UEFI NVRAM

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFirmwareEnvironmentVariableW(string lpName, string lpGuid, byte* pBuffer, uint nSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValueW(string? systemName, string name, out long luid);

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public long Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(nint tokenHandle, bool disableAll, ref TOKEN_PRIVILEGES newState,
        uint bufferLength, nint previousState, nint returnLength);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint handle);

    private static bool EnablePrivilege(string name)
    {
        if (!OpenProcessToken(-1, 0x20 | 0x8, out nint token)) return false; // ADJUST_PRIVILEGES | QUERY
        try
        {
            if (!LookupPrivilegeValueW(null, name, out long luid)) return false;
            var tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = 0x2 }; // SE_PRIVILEGE_ENABLED
            return AdjustTokenPrivileges(token, false, ref tp, (uint)sizeof(TOKEN_PRIVILEGES), 0, 0)
                   && Marshal.GetLastWin32Error() == 0;
        }
        finally { CloseHandle(token); }
    }

    /// <summary>Reads BootOrder and every Boot#### entry. Returns null on a legacy BIOS PC.</summary>
    public static List<FirmwareBootEntry>? FirmwareEntries(List<string> errors)
    {
        EnablePrivilege("SeSystemEnvironmentPrivilege");
        byte* buffer = stackalloc byte[4096];
        uint size = GetFirmwareEnvironmentVariableW("BootOrder", EfiGlobal, buffer, 4096);
        if (size == 0)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == 1) return null; // ERROR_INVALID_FUNCTION: legacy BIOS, no UEFI variables
            errors.Add($"Démarrage UEFI : lecture impossible (Win32 {err})");
            return new List<FirmwareBootEntry>();
        }
        var order = new List<ushort>();
        for (int i = 0; i + 1 < size; i += 2) order.Add(*(ushort*)(buffer + i));

        var entries = new List<FirmwareBootEntry>();
        var ids = new HashSet<ushort>(order);
        for (ushort n = 0; n < 0x40; n++) ids.Add(n); // entries not in BootOrder can still exist
        foreach (var id in ids.OrderBy(x => x))
        {
            string name = $"Boot{id:X4}";
            uint len = GetFirmwareEnvironmentVariableW(name, EfiGlobal, buffer, 4096);
            if (len == 0) continue;
            var entry = ParseLoadOption(new ReadOnlySpan<byte>(buffer, (int)len).ToArray());
            if (entry is null) continue;
            entry.Id = name;
            entry.Order = order.IndexOf(id);
            entries.Add(entry);
        }
        return entries.OrderBy(e => e.Order < 0 ? int.MaxValue : e.Order).ToList();
    }

    /// <summary>One Boot#### entry, even outside the range FirmwareEntries walks.</summary>
    public static FirmwareBootEntry? ReadEntry(ushort id)
    {
        EnablePrivilege("SeSystemEnvironmentPrivilege");
        byte* buffer = stackalloc byte[4096];
        string name = $"Boot{id:X4}";
        uint len = GetFirmwareEnvironmentVariableW(name, EfiGlobal, buffer, 4096);
        if (len == 0) return null;
        var entry = ParseLoadOption(new ReadOnlySpan<byte>(buffer, (int)len).ToArray());
        if (entry is not null) entry.Id = name;
        return entry;
    }

    /// <summary>
    /// BootCurrent = the entry the firmware used for THIS boot; BootNext = a one-shot entry for the next boot.
    /// An EFI cheat started from a USB key leaves BootCurrent pointing to the key, even after it chain-loads Windows.
    /// </summary>
    public static (ushort? Current, ushort? Next) BootCurrentNext()
    {
        EnablePrivilege("SeSystemEnvironmentPrivilege");
        byte* buffer = stackalloc byte[16];
        ushort? Read(string name) => GetFirmwareEnvironmentVariableW(name, EfiGlobal, buffer, 16) >= 2 ? *(ushort*)buffer : null;
        return (Read("BootCurrent"), Read("BootNext"));
    }

    /// <summary>.efi programs on USB keys and external disks plugged in now (a bootable cheat key keeps its loader there).</summary>
    public static List<EfiFile> RemovableEfiFiles(List<string> errors)
    {
        var files = new List<EfiFile>();
        string systemRoot = System.IO.Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (!drive.IsReady || drive.Name.Equals(systemRoot, StringComparison.OrdinalIgnoreCase) || !Drives.IsExternal(drive.Name[0])) continue;
                var options = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 4, IgnoreInaccessible = true };
                var candidates = Directory.EnumerateFiles(drive.Name, "*.efi", new EnumerationOptions { IgnoreInaccessible = true });
                string efiDir = System.IO.Path.Combine(drive.Name, "EFI");
                if (Directory.Exists(efiDir)) candidates = candidates.Concat(Directory.EnumerateFiles(efiDir, "*.efi", options));
                foreach (var file in candidates.Take(100))
                    files.Add(new EfiFile { Path = file, Signed = Authenticode.IsSigned(file), Modified = File.GetLastWriteTimeUtc(file) });
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { errors.Add($"EFI sur {drive.Name} : {e.Message}"); }
        }
        return files;
    }

    /// <summary>
    /// The "loaded from the BIOS before Windows" cheat: the PC boots a USB key holding an EFI loader, which maps the cheat
    /// into the kernel and then starts Windows. Nothing stays on the disk, but this boot leaves traces (pure, tested).
    /// </summary>
    public static List<Finding> AssessBoot(OsInfo os, bool? secureBoot, IEnumerable<UsbDevice> usb, DateTime? lastBoot,
        Func<string, (string Severity, string Keyword)?> keyword)
    {
        var findings = new List<Finding>();
        void Add(string severity, string title, string detail, string? path = null, DateTime? time = null) =>
            findings.Add(new Finding { Severity = severity, Category = "Démarrage", Title = title, Detail = detail, Path = path, Time = time });
        string sb = secureBoot == false ? " Secure Boot est désactivé, ce qui permet de lancer un programme EFI non signé." : "";

        bool bootedElsewhere = false;
        if (os.BootCurrent is { } currentId)
        {
            var current = os.FirmwareEntries.FirstOrDefault(e => e.Id.Equals(currentId, StringComparison.OrdinalIgnoreCase));
            if (current is null)
            {
                bootedElsewhere = true;
                Add("high", "Le PC a démarré sur une entrée qui n'existe plus",
                    $"Ce démarrage a utilisé {currentId}, qui a disparu depuis. Les chargeurs de cheats EFI créent une entrée, démarrent dessus puis l'effacent." + sb, time: lastBoot);
            }
            else if (!(current.Path?.EndsWith(@"\Microsoft\Boot\bootmgfw.efi", StringComparison.OrdinalIgnoreCase) ?? false))
            {
                bootedElsewhere = true;
                bool removable = current.Path is null || current.Description.Contains("USB", StringComparison.OrdinalIgnoreCase);
                Add("high", removable ? "Ce démarrage est passé par une clé USB avant Windows" : "Ce démarrage n'est pas passé par le gestionnaire de Windows",
                    $"Le PC a démarré sur « {current.Description} »" + (current.Path is null ? "" : $" ({current.Path})")
                    + " et pas directement sur Windows Boot Manager. C'est ainsi qu'un cheat EFI se charge « dans le BIOS » avant Windows, puis lance Windows pour se cacher."
                    + sb, current.Path, lastBoot);
            }
        }
        if (os.BootNext is { } next)
            Add("medium", "Un démarrage unique est programmé sur une autre entrée",
                $"BootNext = {next} : au prochain redémarrage le PC démarrera une seule fois sur cette entrée (technique des chargeurs EFI).");

        bool unsignedKey = false;
        foreach (var f in os.RemovableEfiFiles)
        {
            if (keyword(f.Path) is { } kw)
                Add("high", "Clé USB avec un programme EFI au nom de cheat", $"Nom proche de « {kw.Keyword} ».", f.Path, f.Modified);
            else if (!f.Signed)
            {
                unsignedKey = true;
                Add(bootedElsewhere || secureBoot == false ? "high" : "medium", "Clé USB de démarrage avec un programme EFI non signé",
                    "Ce programme se lance avant Windows quand on démarre sur la clé. Les cheats « BIOS / EFI » sont livrés ainsi." + sb, f.Path, f.Modified);
            }
        }

        if (lastBoot is { } boot)
            foreach (var u in usb.Where(u => u.Present && u.LastArrival is { } a && a >= boot.AddMinutes(-2) && a <= boot.AddMinutes(3)))
                Add(bootedElsewhere || unsignedKey ? "high" : "medium", "Clé USB déjà branchée au démarrage du PC",
                    $"{u.Name} était branchée quand le PC a démarré : c'est la condition pour démarrer un cheat EFI depuis une clé." + sb,
                    u.InstanceId, u.LastArrival);
        return findings;
    }

    /// <summary>EFI_LOAD_OPTION: UINT32 Attributes, UINT16 FilePathListLength, CHAR16 Description[], device path nodes.</summary>
    public static FirmwareBootEntry? ParseLoadOption(byte[] data)
    {
        if (data.Length < 8) return null;
        uint attributes = BitConverter.ToUInt32(data, 0);
        int pathListLength = BitConverter.ToUInt16(data, 4);
        int pos = 6;
        var description = new StringBuilder();
        while (pos + 1 < data.Length)
        {
            char c = (char)BitConverter.ToUInt16(data, pos);
            pos += 2;
            if (c == '\0') break;
            description.Append(c);
        }

        string? path = null;
        int end = Math.Min(data.Length, pos + pathListLength);
        while (pos + 4 <= end)
        {
            byte type = data[pos], subType = data[pos + 1];
            int nodeLength = BitConverter.ToUInt16(data, pos + 2);
            if (nodeLength < 4 || pos + nodeLength > end) break;
            if (type == 0x7F && subType == 0xFF) break;                 // end of the device path
            if (type == 0x04 && subType == 0x04)                        // media: file path
                path = (path ?? "") + Encoding.Unicode.GetString(data, pos + 4, nodeLength - 4).TrimEnd('\0');
            pos += nodeLength;
        }
        return new FirmwareBootEntry { Description = description.ToString().Trim(), Path = path, Active = (attributes & 1) != 0 };
    }

    // ------------------------------------------------------------------ Windows boot entries (BCD)

    /// <summary>Boot manager and Windows loaders from HKLM\BCD00000000, with the file each one starts.</summary>
    public static List<BcdEntry> BcdEntries()
    {
        var list = new List<BcdEntry>();
        using var objects = Registry.LocalMachine.OpenSubKey(@"BCD00000000\Objects");
        if (objects is null) return list;
        foreach (var id in objects.GetSubKeyNames())
        {
            using var description = objects.OpenSubKey($@"{id}\Description");
            if (description?.GetValue("Type") is not int type) continue;
            uint t = (uint)type;
            if (t != 0x10200003 && t != 0x10100002) continue; // Windows boot loader, Windows boot manager
            using var name = objects.OpenSubKey($@"{id}\Elements\12000004");
            using var app = objects.OpenSubKey($@"{id}\Elements\12000002");
            list.Add(new BcdEntry
            {
                Description = Clean(name?.GetValue("Element") as string) ?? id,
                ApplicationPath = Clean(app?.GetValue("Element") as string),
            });
        }
        return list;
    }

    // ------------------------------------------------------------------ EFI system partition

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern nint FindFirstVolumeW(char* lpszVolumeName, uint cchBufferLength);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextVolumeW(nint hFindVolume, char* lpszVolumeName, uint cchBufferLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindVolumeClose(nint hFindVolume);

    /// <summary>Every .efi file of the EFI system partition(s), with its signature status. Best effort.</summary>
    public static List<EfiFile> EfiFiles(List<string> errors)
    {
        var files = new List<EfiFile>();
        char* name = stackalloc char[260];
        nint find = FindFirstVolumeW(name, 260);
        if (find == -1) return files;
        try
        {
            do
            {
                string volume = new string(name);
                string efi = Path.Combine(volume, "EFI");
                try
                {
                    if (!Directory.Exists(efi)) continue;
                    var options = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 5, IgnoreInaccessible = true };
                    foreach (var file in Directory.EnumerateFiles(efi, "*.efi", options))
                    {
                        files.Add(new EfiFile
                        {
                            Path = file[(volume.Length - 1)..], // \EFI\…
                            Signed = Authenticode.IsSigned(file),
                            Modified = File.GetLastWriteTimeUtc(file),
                        });
                        if (files.Count >= 300) return files;
                    }
                }
                catch (UnauthorizedAccessException) { errors.Add("Partition EFI : accès refusé"); }
                catch (IOException) { /* not a FAT/NTFS volume we can read */ }
            }
            while (FindNextVolumeW(find, name, 260));
        }
        finally { FindVolumeClose(find); }
        return files;
    }

    // ------------------------------------------------------------------ assessment (pure)

    /// <summary>Registry strings can carry trailing NULs or spaces: never compare raw values.</summary>
    public static string? Clean(string? s) => s is null ? null : new string(s.Where(c => !char.IsControl(c)).ToArray()).Trim();

    private static readonly string[] KnownVendorFolders =
        { @"\EFI\Microsoft\", @"\EFI\Boot\", @"\EFI\ubuntu\", @"\EFI\debian\", @"\EFI\fedora\", @"\EFI\opensuse\", @"\EFI\Linux\",
          @"\EFI\refind\", @"\EFI\Dell\", @"\EFI\HP\", @"\EFI\Lenovo\", @"\EFI\ASUS\", @"\EFI\MSI\", @"\EFI\OEM\", @"\EFI\Insyde\" };

    public static List<Finding> Assess(List<FirmwareBootEntry>? firmware, List<BcdEntry> bcd, List<EfiFile> efi, DateTime now,
        Func<string, (string Severity, string Keyword)?> keyword)
    {
        var findings = new List<Finding>();
        void Add(string severity, string title, string detail, string? path = null, DateTime? time = null) =>
            findings.Add(new Finding { Severity = severity, Category = "Démarrage", Title = title, Detail = detail, Path = path, Time = time });
        static bool IsWindowsBootManager(string? p) => p is not null && p.EndsWith(@"\Microsoft\Boot\bootmgfw.efi", StringComparison.OrdinalIgnoreCase);

        if (firmware is not null)
        {
            var first = firmware.FirstOrDefault(e => e.Active && e.Order >= 0 && e.Path is not null);
            foreach (var e in firmware.Where(e => e.Path is not null))
            {
                if (IsWindowsBootManager(e.Path)) continue;
                bool disguised = e.Description.Contains("Windows", StringComparison.OrdinalIgnoreCase);
                if (disguised)
                    Add("high", "Entrée de démarrage UEFI déguisée en Windows",
                        $"« {e.Description} » ({e.Id}) ne lance pas le gestionnaire de démarrage de Windows mais {e.Path}. "
                        + "Technique des cheats EFI qui se chargent avant Windows sous un faux nom.", e.Path);
                else if (ReferenceEquals(e, first))
                    Add("high", "Le PC démarre d'abord sur un chargeur EFI non-Microsoft",
                        $"Première entrée du démarrage : « {e.Description} » → {e.Path}. Un cheat EFI peut se charger puis lancer Windows.", e.Path);
                else if (keyword(e.Description + " " + e.Path) is { } kw)
                    Add(kw.Severity, "Entrée de démarrage UEFI suspecte", $"« {e.Description} » → {e.Path} : nom proche de « {kw.Keyword} ».", e.Path);
                else
                    Add("low", "Autre chargeur EFI au démarrage", $"« {e.Description} » ({e.Id}) → {e.Path}.", e.Path);
            }
        }

        foreach (var b in bcd)
        {
            string? app = Clean(b.ApplicationPath);
            if (string.IsNullOrEmpty(app)) continue;
            bool normal = app.EndsWith(@"\winload.efi", StringComparison.OrdinalIgnoreCase) || app.EndsWith(@"\winload.exe", StringComparison.OrdinalIgnoreCase)
                          || app.EndsWith(@"\bootmgfw.efi", StringComparison.OrdinalIgnoreCase) || app.EndsWith(@"\bootmgr.efi", StringComparison.OrdinalIgnoreCase)
                          || app.EndsWith(@"\winresume.efi", StringComparison.OrdinalIgnoreCase);
            if (!normal)
                Add("high", "Entrée de démarrage Windows qui lance un fichier inhabituel",
                    $"« {b.Description} » lance {app} au lieu de winload.efi.", app);
        }

        foreach (var f in efi)
        {
            bool microsoftOrFallback = f.Path.StartsWith(@"\EFI\Microsoft\", StringComparison.OrdinalIgnoreCase)
                                       || f.Path.StartsWith(@"\EFI\Boot\", StringComparison.OrdinalIgnoreCase);
            if (keyword(f.Path) is { } kw)
                Add(kw.Severity, "Fichier EFI au nom de cheat", $"nom proche de « {kw.Keyword} » sur la partition de démarrage.", f.Path, f.Modified);
            else if (microsoftOrFallback && !f.Signed)
                Add("high", "Fichier de démarrage non signé à la place d'un fichier Microsoft",
                    "Un .efi non signé dans les dossiers de démarrage de Windows : un cheat EFI a peut-être remplacé le chargeur.", f.Path, f.Modified);
            else if (!KnownVendorFolders.Any(v => f.Path.StartsWith(v, StringComparison.OrdinalIgnoreCase)))
                Add(f.Signed ? "low" : "medium", "Fichier EFI inconnu sur la partition de démarrage",
                    (f.Signed ? "Signé" : "Non signé") + ", hors des dossiers habituels (Microsoft, Linux, constructeurs).", f.Path, f.Modified);
            else if (f.Modified is { } m && now - m < TimeSpan.FromDays(7) && !f.Signed)
                Add("medium", "Fichier EFI non signé modifié récemment", $"Modifié le {m.ToLocalTime():dd/MM/yyyy HH:mm}.", f.Path, m);
        }
        return findings;
    }
}
