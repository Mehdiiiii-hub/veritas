using System.Diagnostics;
using System.Security.Principal;
using Microsoft.Win32;

namespace Veritas.Scanner;

/// <summary>Windows artefacts collected for the staff: system info, BAM, Prefetch, recycle bin.</summary>
internal static class Forensics
{
    public const int MaxListEntries = 300;

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static SystemInfo CollectSystemInfo(List<string> errors)
    {
        var info = new SystemInfo
        {
            MachineName = Environment.MachineName,
            UserName = Environment.UserName,
            IsAdmin = IsAdministrator(),
            LastBoot = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64),
        };

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            if (key is not null)
            {
                string product = key.GetValue("ProductName") as string ?? "Windows";
                string build = key.GetValue("CurrentBuild") as string ?? "?";
                string display = key.GetValue("DisplayVersion") as string ?? "";
                // Windows 11 still reports "Windows 10" in ProductName.
                if (int.TryParse(build, out int b) && b >= 22000) product = product.Replace("Windows 10", "Windows 11");
                info.OsVersion = $"{product} {display} (build {build}.{key.GetValue("UBR")})".Replace("  ", " ");
                if (key.GetValue("InstallDate") is int installUnix)
                    info.InstallDate = DateTimeOffset.FromUnixTimeSeconds((uint)installUnix).UtcDateTime;
            }
        }
        catch (Exception e) { errors.Add($"OS info: {e.Message}"); }

        info.VmIndicators = DetectVirtualMachine();
        return info;
    }

    private static List<string> DetectVirtualMachine()
    {
        var found = new List<string>();
        string[] markers = { "VMware", "VirtualBox", "VBOX", "QEMU", "KVM", "Xen", "Parallels", "Virtual Machine", "Hyper-V" };
        try
        {
            using var bios = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
            string text = string.Join(" ", new[] { "SystemManufacturer", "SystemProductName", "BIOSVendor" }
                .Select(v => bios?.GetValue(v) as string ?? ""));
            found.AddRange(markers.Where(m => text.Contains(m, StringComparison.OrdinalIgnoreCase)).Select(m => $"BIOS: {m}"));
        }
        catch { /* not fatal */ }

        foreach (var proc in new[] { "vmtoolsd", "VBoxService", "VBoxTray", "qemu-ga", "prl_tools" })
        {
            var running = Process.GetProcessesByName(proc);
            if (running.Length > 0) found.Add($"Process: {proc}.exe");
            foreach (var p in running) p.Dispose();
        }
        if (Environment.UserName.Equals("WDAGUtilityAccount", StringComparison.OrdinalIgnoreCase))
            found.Add("Windows Sandbox");
        return found;
    }

    /// <summary>Maps kernel device prefixes (\Device\HarddiskVolume3) to drive letters (C:).</summary>
    public static Dictionary<string, string> DeviceMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var drive in DriveInfo.GetDrives())
        {
            string letter = drive.Name.TrimEnd('\\');
            string? device = Native.DosDeviceTarget(letter);
            if (device is not null) map[device] = letter;
        }
        return map;
    }

    public static string ToDosPath(string path, Dictionary<string, string> devices)
    {
        foreach (var (device, letter) in devices)
            if (path.StartsWith(device + "\\", StringComparison.OrdinalIgnoreCase))
                return letter + path[device.Length..];
        return path;
    }

    /// <summary>
    /// Background Activity Moderator: last execution time of every program, per user.
    /// Survives the deletion of the executable.
    /// </summary>
    public static List<BamEntry> ReadBam(Dictionary<string, string> devices, List<string> errors)
    {
        var entries = new List<BamEntry>();
        string[] roots =
        {
            @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", // Windows 10 1809+
            @"SYSTEM\CurrentControlSet\Services\bam\UserSettings",       // older builds
        };
        foreach (var root in roots)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(root);
                if (key is null) continue;
                foreach (var sid in key.GetSubKeyNames())
                {
                    using var userKey = key.OpenSubKey(sid);
                    if (userKey is null) continue;
                    foreach (var valueName in userKey.GetValueNames())
                    {
                        if (userKey.GetValue(valueName) is not byte[] data || data.Length < 8) continue;
                        long fileTime = BitConverter.ToInt64(data, 0);
                        if (fileTime <= 0) continue;
                        DateTime lastRun;
                        try { lastRun = DateTime.FromFileTimeUtc(fileTime); } catch { continue; }
                        entries.Add(new BamEntry(ToDosPath(valueName, devices), lastRun, sid));
                    }
                }
            }
            catch (Exception e) { errors.Add($"BAM ({root}): {e.Message}"); }
        }
        return entries.OrderByDescending(e => e.LastRun).Take(MaxListEntries).ToList();
    }

    public static RecycleBinInfo ReadRecycleBin(List<string> errors)
    {
        var info = new RecycleBinInfo();
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            string? drive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            string dir = Path.Combine(drive ?? @"C:\", "$Recycle.Bin", identity.User?.Value ?? "");
            if (Directory.Exists(dir)) info.LastModified = Directory.GetLastWriteTimeUtc(dir);
        }
        catch (Exception e) { errors.Add($"Recycle bin: {e.Message}"); }
        return info;
    }
}
