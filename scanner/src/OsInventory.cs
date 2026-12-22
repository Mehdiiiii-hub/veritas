using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Veritas.Scanner;

/// <summary>Which Windows is being checked, and which other ones exist on this PC.</summary>
internal sealed class OsInfo
{
    /// <summary>Bus of the disk Windows runs from: Sata, Nvme, Usb, Sd…</summary>
    public string? SystemBus { get; set; }
    /// <summary>Windows To Go / portable Windows flag.</summary>
    public bool Portable { get; set; }
    /// <summary>Windows entries offered at boot (BCD), recovery excluded.</summary>
    public List<string> BootEntries { get; set; } = new();
    public List<OtherWindows> OtherWindows { get; set; } = new();
    public bool FiveMInstalled { get; set; }
    /// <summary>Last time FiveM wrote a log on THIS Windows.</summary>
    public DateTime? FiveMLastUsed { get; set; }
    /// <summary>UEFI or BIOS (legacy).</summary>
    public string? FirmwareMode { get; set; }
    public List<FirmwareBootEntry> FirmwareEntries { get; set; } = new();
    public List<BcdEntry> Bcd { get; set; } = new();
    public List<EfiFile> EfiFiles { get; set; } = new();
    /// <summary>Boot#### used for this boot, and the one-shot entry for the next boot.</summary>
    public string? BootCurrent { get; set; }
    public string? BootNext { get; set; }
    /// <summary>.efi programs on USB keys / external disks plugged in during the scan.</summary>
    public List<EfiFile> RemovableEfiFiles { get; set; } = new();
}

internal sealed class OtherWindows
{
    /// <summary>Drive letter, or \\?\Volume{…}\ for a partition without a letter.</summary>
    public string Location { get; set; } = "";
    /// <summary>Last write of that Windows' registry hives: roughly the last time it ran.</summary>
    public DateTime? LastUsed { get; set; }
    public DateTime? FiveMLastUsed { get; set; }
    public List<string> Users { get; set; } = new();
}

/// <summary>
/// Counters the "clean OS" bypass: the player cheats on one Windows and shows another, clean one during the
/// screenshare (second disk or partition, Windows on a USB key, virtual machine). Looks for other Windows
/// installations and when they (and FiveM on them) were last used, extra boot entries, Windows running from
/// a USB disk, and a Windows on which FiveM is missing or has not been used recently.
/// </summary>
internal static unsafe class OsInventory
{
    // ------------------------------------------------------------------ collection (Windows only)

    public static OsInfo Collect(List<string> errors)
    {
        var info = new OsInfo();
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string systemRoot = Path.GetPathRoot(windows) ?? @"C:\";

        try { info.SystemBus = BusType(systemRoot.TrimEnd('\\')); }
        catch (Exception e) { errors.Add($"Disque système : {e.Message}"); }

        try
        {
            using var control = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control");
            info.Portable = control?.GetValue("PortableOperatingSystem") is int p && p != 0;
        }
        catch { /* not readable */ }

        try { info.BootEntries = BootEntries(); }
        catch (Exception e) { errors.Add($"Entrées de démarrage : {e.Message}"); }

        try { info.OtherWindows = OtherInstallations(systemRoot); }
        catch (Exception e) { errors.Add($"Autres Windows : {e.Message}"); }

        try
        {
            var firmware = BootChain.FirmwareEntries(errors);
            info.FirmwareMode = firmware is null ? "BIOS (legacy)" : "UEFI";
            info.FirmwareEntries = firmware ?? new();
        }
        catch (Exception e) { errors.Add($"Démarrage UEFI : {e.Message}"); }
        if (info.FirmwareMode == "UEFI")
            try
            {
                var (current, next) = BootChain.BootCurrentNext();
                info.BootCurrent = current is { } c ? $"Boot{c:X4}" : null;
                if (current is { } cur && !info.FirmwareEntries.Any(e => e.Id == info.BootCurrent) && BootChain.ReadEntry(cur) is { } extra)
                    info.FirmwareEntries.Add(extra);
                info.BootNext = next is { } n ? $"Boot{n:X4}" : null;
            }
            catch (Exception e) { errors.Add($"BootCurrent : {e.Message}"); }
        try { info.RemovableEfiFiles = BootChain.RemovableEfiFiles(errors); } catch (Exception e) { errors.Add($"EFI clés USB : {e.Message}"); }
        try { info.Bcd = BootChain.BcdEntries(); } catch (Exception e) { errors.Add($"BCD : {e.Message}"); }
        try { info.EfiFiles = BootChain.EfiFiles(errors); } catch (Exception e) { errors.Add($"Partition EFI : {e.Message}"); }

        string fivemApp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FiveM", "FiveM.app");
        info.FiveMInstalled = Directory.Exists(fivemApp);
        if (info.FiveMInstalled) info.FiveMLastUsed = LatestLog(fivemApp);
        return info;
    }

    /// <summary>Newest file in FiveM.app\logs (FiveM writes one per session).</summary>
    private static DateTime? LatestLog(string fivemApp)
    {
        try
        {
            string logs = Path.Combine(fivemApp, "logs");
            if (!Directory.Exists(logs)) return null;
            return new DirectoryInfo(logs).EnumerateFiles().Select(f => (DateTime?)f.LastWriteTimeUtc).Max();
        }
        catch { return null; }
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern nint FindFirstVolumeW(char* lpszVolumeName, uint cchBufferLength);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextVolumeW(nint hFindVolume, char* lpszVolumeName, uint cchBufferLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindVolumeClose(nint hFindVolume);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPointW(string lpszVolumeMountPoint, char* lpszVolumeName, uint cchBufferLength);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumePathNamesForVolumeNameW(string lpszVolumeName, char* lpszVolumePathNames, uint cchBufferLength, out uint lpcchReturnLength);

    /// <summary>Every volume, with or without a drive letter, that holds a Windows installation other than this one.</summary>
    private static List<OtherWindows> OtherInstallations(string systemRoot)
    {
        var result = new List<OtherWindows>();
        char* name = stackalloc char[260];
        string? current = GetVolumeNameForVolumeMountPointW(systemRoot, name, 260) ? new string(name) : null;

        nint find = FindFirstVolumeW(name, 260);
        if (find == -1) return result;
        try
        {
            char* paths = stackalloc char[1024];
            do
            {
                string volume = new string(name); // \\?\Volume{GUID}\
                if (current is not null && volume.Equals(current, StringComparison.OrdinalIgnoreCase)) continue;
                string hive = Path.Combine(volume, @"Windows\System32\config\SOFTWARE");
                bool exists;
                try { exists = File.Exists(hive); } catch { exists = false; }
                if (!exists) continue;

                string location = volume;
                if (GetVolumePathNamesForVolumeNameW(volume, paths, 1024, out _))
                {
                    string first = new string(paths);
                    if (first.Length > 0) location = first;
                }
                var other = new OtherWindows { Location = location };
                try
                {
                    other.LastUsed = new[] { "SOFTWARE", "SYSTEM" }
                        .Select(h => Path.Combine(volume, @"Windows\System32\config", h))
                        .Where(File.Exists).Select(f => (DateTime?)File.GetLastWriteTimeUtc(f)).Max();
                }
                catch { /* unreadable */ }

                try
                {
                    foreach (var user in Directory.EnumerateDirectories(Path.Combine(volume, "Users")))
                    {
                        string userName = Path.GetFileName(user);
                        if (userName is "Public" or "Default" or "Default User" or "All Users") continue;
                        other.Users.Add(userName);
                        var used = LatestLog(Path.Combine(user, @"AppData\Local\FiveM\FiveM.app"));
                        if (used is { } u && (other.FiveMLastUsed is null || u > other.FiveMLastUsed)) other.FiveMLastUsed = u;
                    }
                }
                catch { /* profiles of another Windows may be locked by their permissions */ }
                result.Add(other);
            }
            while (FindNextVolumeW(find, name, 260));
        }
        finally { FindVolumeClose(find); }
        return result;
    }

    /// <summary>Windows boot loaders declared in the BCD store (HKLM\BCD00000000), recovery excluded.</summary>
    private static List<string> BootEntries()
    {
        var entries = new List<string>();
        using var objects = Registry.LocalMachine.OpenSubKey(@"BCD00000000\Objects");
        if (objects is null) return entries;
        foreach (var id in objects.GetSubKeyNames())
        {
            using var description = objects.OpenSubKey($@"{id}\Description");
            if (description?.GetValue("Type") is not int type || (uint)type != 0x10200003) continue; // Windows boot loader
            using var element = objects.OpenSubKey($@"{id}\Elements\12000004");
            string text = element?.GetValue("Element") as string ?? id;
            if (text.Contains("Recovery", StringComparison.OrdinalIgnoreCase) || text.Contains("récupération", StringComparison.OrdinalIgnoreCase)
                || text.Contains("WinRE", StringComparison.OrdinalIgnoreCase)) continue;
            entries.Add(text);
        }
        return entries;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        nint lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, nint hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, void* lpInBuffer, uint nInBufferSize,
        void* lpOutBuffer, uint nOutBufferSize, out uint lpBytesReturned, nint lpOverlapped);

    /// <summary>Bus of the disk behind a drive letter (IOCTL_STORAGE_QUERY_PROPERTY, StorageDeviceProperty).</summary>
    internal static string? BusType(string drive)
    {
        using var handle = CreateFileW($@"\\.\{drive}", 0, 0x1 | 0x2, 0, 3, 0, 0);
        if (handle.IsInvalid) return null;
        int* query = stackalloc int[3]; // PropertyId = 0, QueryType = 0, AdditionalParameters
        query[0] = 0; query[1] = 0; query[2] = 0;
        byte* output = stackalloc byte[1024];
        if (!DeviceIoControl(handle, 0x2D1400, query, 12, output, 1024, out uint returned, 0) || returned < 32) return null;
        int bus = *(int*)(output + 28);
        return bus switch
        {
            1 => "Scsi", 2 => "Atapi", 3 => "Ata", 6 => "Fibre", 7 => "Usb", 8 => "Raid", 10 => "Sas", 11 => "Sata",
            12 => "Sd", 13 => "Mmc", 14 => "Virtual", 15 => "FileBackedVirtual", 17 => "Nvme", 18 => "Scm", 19 => "Ufs",
            _ => $"Bus {bus}",
        };
    }

    // ------------------------------------------------------------------ assessment (pure, testable anywhere)

    /// <summary>Turns the inventory into findings. <paramref name="executions"/> is the number of BAM + UserAssist entries.</summary>
    public static List<Finding> Assess(OsInfo info, DateTime now, DateTime? windowsInstalled, int executions, bool vmDetected)
    {
        var findings = new List<Finding>();
        void Add(string severity, string title, string detail, string? path = null, DateTime? time = null) =>
            findings.Add(new Finding { Severity = severity, Category = "Autre Windows", Title = title, Detail = detail, Path = path, Time = time });

        if (info.Portable || info.SystemBus is "Usb" or "Sd" or "Mmc")
            Add("high", "Windows démarré depuis une clé USB ou un disque externe",
                $"Le Windows contrôlé tourne depuis un disque {(info.Portable ? "portable (Windows To Go)" : info.SystemBus)} : "
                + "le PC a peut-être un autre Windows, celui où le joueur joue vraiment.");
        if (info.SystemBus is "Virtual" or "FileBackedVirtual")
            Add("high", "Windows démarré depuis un disque virtuel (VHD)",
                "Le Windows contrôlé tourne depuis un fichier disque virtuel : ce n'est probablement pas le Windows de jeu.");

        foreach (var other in info.OtherWindows)
        {
            string users = other.Users.Count > 0 ? $" Comptes : {string.Join(", ", other.Users)}." : "";
            if (other.FiveMLastUsed is { } fivem && now - fivem < TimeSpan.FromDays(14))
                Add("high", "FiveM utilisé sur un AUTRE Windows de ce PC",
                    $"Un autre Windows ({other.Location}) contient FiveM, utilisé le {fivem.ToLocalTime():dd/MM/yyyy HH:mm}. "
                    + "Le check est peut-être fait sur un Windows « propre » pendant que le joueur triche sur l'autre." + users,
                    other.Location, fivem);
            else if (other.LastUsed is { } used && now - used < TimeSpan.FromDays(7))
                Add("high", "Autre Windows utilisé récemment sur ce PC",
                    $"Un autre Windows ({other.Location}) a tourné le {used.ToLocalTime():dd/MM/yyyy HH:mm}. "
                    + "Demande au joueur de redémarrer dessus, ou de prouver qu'il ne joue pas dessus." + users,
                    other.Location, used);
            else
                Add("low", "Autre Windows présent sur ce PC",
                    $"Un autre Windows ({other.Location}) existe" + (other.LastUsed is { } u ? $", dernière utilisation le {u.ToLocalTime():dd/MM/yyyy}" : "") + "." + users,
                    other.Location, other.LastUsed);
        }

        if (info.BootEntries.Count > 1)
            Add("medium", $"{info.BootEntries.Count} Windows proposés au démarrage",
                "Entrées de démarrage : " + string.Join(" · ", info.BootEntries) + ". Le joueur peut choisir un Windows propre pour le check.");

        if (!info.FiveMInstalled)
            Add("medium", "FiveM n'est pas installé sur ce Windows",
                "Si le joueur joue à FiveM sur ce PC, c'est sur un autre Windows (autre disque, autre partition, autre PC) : ce check ne porte pas sur le bon système.");
        else if (info.FiveMLastUsed is { } last && now - last > TimeSpan.FromDays(3))
            Add("medium", $"FiveM pas utilisé sur ce Windows depuis {(int)(now - last).TotalDays} jours",
                $"Dernière session FiveM ici : {last.ToLocalTime():dd/MM/yyyy HH:mm}. Si le joueur a joué plus récemment, c'était sur un autre système.",
                null, last);

        if (windowsInstalled is { } installed && now - installed < TimeSpan.FromDays(14) && executions < 25 && !vmDetected)
            Add("medium", "Windows quasi neuf et presque vide",
                $"Installé le {installed.ToLocalTime():dd/MM/yyyy}, seulement {executions} programme(s) lancé(s) enregistré(s) : "
                + "profil d'un Windows préparé pour passer le check.", null, installed);

        return findings;
    }
}
