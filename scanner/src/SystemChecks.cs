using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace Veritas.Scanner;

/// <summary>
/// System-level inventory for cheats that hide below Windows: USB / PCI devices (DMA cards),
/// kernel drivers, boot configuration (test signing, Secure Boot), Defender exclusions,
/// and services restarted after boot.
/// </summary>
internal static unsafe class SystemChecks
{
    // ------------------------------------------------------------------ devices (SetupAPI)

    private const uint DIGCF_ALLCLASSES = 0x4;

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA
    {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public nint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DEVPROPKEY
    {
        public Guid fmtid;
        public uint pid;
        public DEVPROPKEY(string guid, uint id) { fmtid = new Guid(guid); pid = id; }
    }

    private static readonly DEVPROPKEY FriendlyName = new("a45c254e-df1c-4efd-8020-67d146a850e0", 14);
    private static readonly DEVPROPKEY DeviceDesc = new("a45c254e-df1c-4efd-8020-67d146a850e0", 2);
    private static readonly DEVPROPKEY FirstInstallDate = new("83da6326-97a6-4088-9453-a1923f573b29", 101);
    private static readonly DEVPROPKEY LastArrivalDate = new("83da6326-97a6-4088-9453-a1923f573b29", 102);
    private static readonly DEVPROPKEY LastRemovalDate = new("83da6326-97a6-4088-9453-a1923f573b29", 103);
    private static readonly DEVPROPKEY IsPresent = new("540b947e-8b40-45bc-a8a2-6a0b894cbda2", 5);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint SetupDiGetClassDevsW(nint classGuid, string? enumerator, nint hwndParent, uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiEnumDeviceInfo(nint deviceInfoSet, uint memberIndex, ref SP_DEVINFO_DATA deviceInfoData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceInstanceIdW(nint deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData,
        char* deviceInstanceId, uint deviceInstanceIdSize, out uint requiredSize);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDevicePropertyW(nint deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData,
        ref DEVPROPKEY propertyKey, out uint propertyType, byte* propertyBuffer, uint propertyBufferSize, out uint requiredSize, uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiDestroyDeviceInfoList(nint deviceInfoSet);

    /// <summary>Every device ever seen under an enumerator ("USBSTOR", "USB", "PCI"), present or not.</summary>
    public static List<DeviceEntry> Devices(string enumerator, List<string> errors)
    {
        var result = new List<DeviceEntry>();
        nint set = SetupDiGetClassDevsW(0, enumerator, 0, DIGCF_ALLCLASSES);
        if (set == -1)
        {
            errors.Add($"Périphériques {enumerator} : énumération impossible (Win32 {Marshal.GetLastWin32Error()})");
            return result;
        }
        try
        {
            var data = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
            char* idBuffer = stackalloc char[512];
            for (uint i = 0; SetupDiEnumDeviceInfo(set, i, ref data) && i < 5000; i++)
            {
                if (!SetupDiGetDeviceInstanceIdW(set, ref data, idBuffer, 512, out _)) continue;
                result.Add(new DeviceEntry
                {
                    InstanceId = new string(idBuffer),
                    Name = ReadString(set, ref data, FriendlyName) ?? ReadString(set, ref data, DeviceDesc) ?? "",
                    FirstInstalled = ReadTime(set, ref data, FirstInstallDate),
                    LastArrival = ReadTime(set, ref data, LastArrivalDate),
                    LastRemoval = ReadTime(set, ref data, LastRemovalDate),
                    Present = ReadBool(set, ref data, IsPresent) ?? false,
                });
            }
        }
        finally { SetupDiDestroyDeviceInfoList(set); }
        return result;
    }

    private static byte[]? ReadProperty(nint set, ref SP_DEVINFO_DATA data, DEVPROPKEY key)
    {
        byte* buffer = stackalloc byte[1024];
        if (!SetupDiGetDevicePropertyW(set, ref data, ref key, out _, buffer, 1024, out uint size, 0) || size == 0 || size > 1024)
            return null;
        return new ReadOnlySpan<byte>(buffer, (int)size).ToArray();
    }

    private static string? ReadString(nint set, ref SP_DEVINFO_DATA data, DEVPROPKEY key)
    {
        var bytes = ReadProperty(set, ref data, key);
        return bytes is null ? null : Encoding.Unicode.GetString(bytes).TrimEnd('\0').Trim();
    }

    private static DateTime? ReadTime(nint set, ref SP_DEVINFO_DATA data, DEVPROPKEY key)
    {
        var bytes = ReadProperty(set, ref data, key);
        if (bytes is null || bytes.Length < 8) return null;
        try { return DateTime.FromFileTimeUtc(BitConverter.ToInt64(bytes, 0)); } catch { return null; }
    }

    private static bool? ReadBool(nint set, ref SP_DEVINFO_DATA data, DEVPROPKEY key)
    {
        var bytes = ReadProperty(set, ref data, key);
        return bytes is null || bytes.Length == 0 ? null : bytes[0] != 0;
    }

    /// <summary>USB storage history (keys, external disks) plus every USB / PCI device, for DMA hardware.</summary>
    public static List<UsbDevice> UsbStorage(List<string> errors) =>
        Devices("USBSTOR", errors).Select(d => new UsbDevice
        {
            Name = d.Name,
            InstanceId = d.InstanceId,
            Serial = d.InstanceId.Split('\\').LastOrDefault()?.Split('&').FirstOrDefault(),
            FirstInstalled = d.FirstInstalled,
            LastArrival = d.LastArrival,
            LastRemoval = d.LastRemoval,
            Present = d.Present,
        })
        .OrderByDescending(d => d.LastArrival ?? d.FirstInstalled ?? DateTime.MinValue)
        .ToList();

    // ------------------------------------------------------------------ kernel drivers

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool K32EnumDeviceDrivers(nint* lpImageBase, uint cb, out uint lpcbNeeded);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint K32GetDeviceDriverFileNameW(nint imageBase, char* lpFilename, uint nSize);

    /// <summary>Full paths of the kernel drivers loaded right now.</summary>
    public static List<string> LoadedDrivers(Dictionary<string, string> devices, List<string> errors)
    {
        var paths = new List<string>();
        nint* bases = stackalloc nint[2048];
        if (!K32EnumDeviceDrivers(bases, (uint)(sizeof(nint) * 2048), out uint needed))
        {
            errors.Add($"Pilotes chargés : liste impossible (Win32 {Marshal.GetLastWin32Error()})");
            return paths;
        }
        int count = (int)Math.Min(needed / (uint)sizeof(nint), 2048);
        char* name = stackalloc char[1024];
        for (int i = 0; i < count; i++)
        {
            uint n = K32GetDeviceDriverFileNameW(bases[i], name, 1024);
            if (n > 0) paths.Add(NormalizeDriverPath(new string(name, 0, (int)n), devices));
        }
        return paths;
    }

    /// <summary>Turns kernel-style paths (\SystemRoot\..., \??\C:\..., System32\drivers\x.sys) into C:\... paths.</summary>
    public static string NormalizeDriverPath(string raw, Dictionary<string, string> devices)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string path = raw.Trim().Trim('"');
        if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) return Path.Combine(windows, path[12..]);
        if (path.StartsWith(@"\??\")) return path[4..];
        if (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return Forensics.ToDosPath(path, devices);
        if (path.StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase))
            return Path.Combine(Path.GetPathRoot(windows) ?? @"C:\", path[1..]);
        if (path.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || path.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase))
            return Path.Combine(windows, path);
        return path;
    }

    /// <summary>Kernel / file-system driver services registered on the PC (loaded or not).</summary>
    public static List<(string Service, string Path)> DriverServices(Dictionary<string, string> devices)
    {
        var list = new List<(string, string)>();
        using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (services is null) return list;
        foreach (var name in services.GetSubKeyNames())
        {
            try
            {
                using var key = services.OpenSubKey(name);
                if (key?.GetValue("Type") is not int type || (type != 1 && type != 2)) continue;
                if (key.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string image) continue;
                list.Add((name, NormalizeDriverPath(Environment.ExpandEnvironmentVariables(image), devices)));
            }
            catch { /* protected key */ }
        }
        return list;
    }

    /// <summary>Drivers installed as services in the last 7 days (System event 7045).</summary>
    public static List<(DateTime Time, string Service, string Path)> RecentDriverInstalls(Dictionary<string, string> devices, List<string> errors)
    {
        var list = new List<(DateTime, string, string)>();
        try
        {
            var query = new EventLogQuery("System", PathType.LogName,
                "*[System[Provider[@Name='Service Control Manager'] and (EventID=7045) and TimeCreated[timediff(@SystemTime) <= 604800000]]]")
            { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            for (int i = 0; i < 200; i++)
            {
                using var record = reader.ReadEvent();
                if (record is null) break;
                var props = record.Properties;
                if (props.Count < 2 || props[1].Value is not string image) continue;
                string path = NormalizeDriverPath(Environment.ExpandEnvironmentVariables(image), devices);
                if (!path.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)) continue;
                list.Add((record.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow, props[0].Value as string ?? "?", path));
            }
        }
        catch (Exception e) { errors.Add($"Pilotes installés récemment : {e.Message}"); }
        return list;
    }

    // ------------------------------------------------------------------ boot & security configuration

    public static SecurityState Security(List<string> errors)
    {
        var state = new SecurityState();
        try
        {
            using var control = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control");
            string options = (control?.GetValue("SystemStartOptions") as string ?? "").ToUpperInvariant();
            state.BootOptions = options.Trim();
            state.TestSigning = options.Contains("TESTSIGNING");
            state.IntegrityChecksDisabled = options.Contains("DISABLE_INTEGRITY_CHECKS") || options.Contains("NOINTEGRITYCHECKS");
            state.KernelDebug = options.Split(' ', StringSplitOptions.RemoveEmptyEntries).Any(o => o is "DEBUG" or "DEBUGPORT=" || o.StartsWith("DEBUGPORT"));

            using var secureBoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            state.SecureBoot = secureBoot?.GetValue("UEFISecureBootEnabled") is int sb ? sb == 1 : null;

            using var hvci = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity");
            state.MemoryIntegrity = hvci?.GetValue("Enabled") is int h ? h == 1 : null;

            using var ci = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\CI\Config");
            state.VulnerableDriverBlocklist = ci?.GetValue("VulnerableDriverBlocklistEnable") is int v ? v == 1 : null;

            using var dg = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\DeviceGuard");
            // VBS running: 1 = enabled, 2 = running. SecurityServicesRunning contains 2 when HVCI is actually active.
            if (dg?.GetValue("EnableVirtualizationBasedSecurity") is int vbs) state.Vbs = vbs == 1;
            if (options.Contains("HYPERVISORLAUNCHTYPE")) // bcd loader option carried into the boot string
                state.HypervisorLaunch = options.Contains("HYPERVISORLAUNCHTYPE OFF") || options.Contains("HYPERVISORLAUNCHTYPE=OFF") ? "Off" : "On";
        }
        catch (Exception e) { errors.Add($"Configuration de démarrage : {e.Message}"); }

        try
        {
            using var rtp = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection");
            if (rtp?.GetValue("DisableRealtimeMonitoring") is int off) state.DefenderRealtime = off == 0;
        }
        catch { /* Defender not installed */ }

        try
        {
            foreach (var kind in new[] { "Paths", "Processes" })
            {
                using var key = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Microsoft\Windows Defender\Exclusions\{kind}");
                if (key is null) continue;
                state.DefenderExclusionsReadable = true;
                state.DefenderExclusions.AddRange(key.GetValueNames());
            }
        }
        catch (System.Security.SecurityException) { state.DefenderExclusionsReadable = false; }
        catch (UnauthorizedAccessException) { state.DefenderExclusionsReadable = false; }

        return state;
    }

    // ------------------------------------------------------------------ services restarted after boot

    /// <summary>Start time of the process hosting each tracing service, to spot restarts that wipe traces.</summary>
    public static List<(string Name, DateTime Started)> TracingServiceStarts()
    {
        var list = new List<(string, DateTime)>();
        foreach (var service in new[] { "DPS", "PcaSvc", "EventLog", "SysMain" })
        {
            var (found, running, pid) = Native.QueryService(service);
            if (!found || !running || pid == 0) continue;
            try
            {
                using var p = Process.GetProcessById((int)pid);
                list.Add((service, p.StartTime.ToUniversalTime()));
            }
            catch { /* exited or protected */ }
        }
        try
        {
            var explorers = Process.GetProcessesByName("explorer");
            var starts = new List<DateTime>();
            foreach (var p in explorers)
            {
                try { starts.Add(p.StartTime.ToUniversalTime()); } catch { }
                p.Dispose();
            }
            if (starts.Count > 0) list.Add(("explorer.exe", starts.Min()));
        }
        catch { /* ignore */ }
        return list;
    }
}

internal sealed class DeviceEntry
{
    public string InstanceId { get; set; } = "";
    public string Name { get; set; } = "";
    public DateTime? FirstInstalled { get; set; }
    public DateTime? LastArrival { get; set; }
    public DateTime? LastRemoval { get; set; }
    public bool Present { get; set; }
}
