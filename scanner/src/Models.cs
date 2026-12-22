using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Veritas.Scanner;

internal static class Json
{
    /// <summary>
    /// Source-generated (no reflection): lets the exe be trimmed, so it downloads fast on the checked PC.
    /// </summary>
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
        TypeInfoResolver = VeritasJsonContext.Default,
    };

    public static JsonTypeInfo<ScanReport> Report => (JsonTypeInfo<ScanReport>)Options.GetTypeInfo(typeof(ScanReport));
    public static JsonTypeInfo<RuleSet> Rules => (JsonTypeInfo<RuleSet>)Options.GetTypeInfo(typeof(RuleSet));
    public static JsonTypeInfo<ScanConfig> Config => (JsonTypeInfo<ScanConfig>)Options.GetTypeInfo(typeof(ScanConfig));
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ScanReport))]
[JsonSerializable(typeof(ScanConfig))]
[JsonSerializable(typeof(RuleSet))]
internal sealed partial class VeritasJsonContext : JsonSerializerContext;

// ------------------------------------------------------------------ config received from the panel

internal sealed class ScanConfig
{
    public long CheckId { get; set; }
    public string Label { get; set; } = "";
    public List<ProcessTarget> Processes { get; set; } = new();
}

internal sealed class ProcessTarget
{
    public string Name { get; set; } = "";
    public string Kind { get; set; } = "";   // service | process | sha1
    public List<DetectionString> Strings { get; set; } = new();
}

internal sealed class DetectionString
{
    public long Id { get; set; }
    public string Value { get; set; } = "";
    public string Client { get; set; } = "";
}

// ------------------------------------------------------------------ report sent back

internal sealed class ScanReport
{
    public string ScannerVersion { get; set; } = "";
    /// <summary>scan (local, nothing sent) or check (panel, PIN)</summary>
    public string Mode { get; set; } = "check";
    public string RulesVersion { get; set; } = "";
    /// <summary>Computed locally for the HTML report; the panel recomputes its own.</summary>
    public string? Verdict { get; set; }
    public DateTime StartedAt { get; set; }
    public DateTime FinishedAt { get; set; }
    public long DurationMs { get; set; }
    public SystemInfo System { get; set; } = new();
    public List<Detection> Detections { get; } = new();
    public List<Finding> Findings { get; } = new();
    /// <summary>Every program recorded in the memory of DPS and PcaSvc, deleted ones included.</summary>
    public List<ExecutionTrace> ExecutionTraces { get; set; } = new();
    /// <summary>Executables created, renamed or deleted, from the NTFS journal (USN).</summary>
    public List<FileEvent> FileEvents { get; set; } = new();
    public List<UsbDevice> UsbDevices { get; set; } = new();
    /// <summary>Kernel drivers worth showing: outside Windows, flagged, or recently installed.</summary>
    public List<DriverInfo> Drivers { get; set; } = new();
    public SecurityState Security { get; set; } = new();
    /// <summary>This Windows and the other ones on the PC (counters the "clean OS" bypass).</summary>
    public OsInfo Os { get; set; } = new();
    /// <summary>Creation date of the NTFS journal of each drive: a recent one means it was deleted.</summary>
    public Dictionary<string, DateTime> JournalCreated { get; set; } = new();
    /// <summary>Deep scan only: whole-disk and all-process sweep.</summary>
    public DeepSummary? Deep { get; set; }
    /// <summary>Executables hidden behind a harmless extension (.png, .txt…).</summary>
    public List<string> HiddenExecutables { get; set; } = new();
    /// <summary>Executables sitting in the recycle bin, with their original path.</summary>
    public List<RecycledFile> RecycledExecutables { get; set; } = new();
    /// <summary>Programs the user launched from the shell (UserAssist): path, run count, last run.</summary>
    public List<UserAssistEntry> UserAssist { get; set; } = new();
    /// <summary>Applications installed in the last 14 days, and MSI applications uninstalled in the last 7.</summary>
    public List<InstalledApp> InstalledApps { get; set; } = new();
    /// <summary>Suspicious commands from the PowerShell history and the Win+R box (only matching lines are kept).</summary>
    public List<CommandTrace> Commands { get; set; } = new();
    public List<ProcessScan> ProcessScans { get; } = new();
    public Sha1Summary? Sha1Scan { get; set; }
    public List<BamEntry> Bam { get; set; } = new();
    public List<PrefetchEntry> Prefetch { get; set; } = new();
    /// <summary>Programs Windows recorded in Amcache (outside \Windows), with their SHA-1.</summary>
    public List<AmcacheEntry> Amcache { get; set; } = new();
    /// <summary>Every dated trace in one chronological list (most recent first).</summary>
    public List<TimelineEvent> Timeline { get; set; } = new();
    /// <summary>Programs and archives that came through Discord, or files hidden in Discord's folders.</summary>
    public List<DiscordTrace> Discord { get; set; } = new();
    public RecycleBinInfo RecycleBin { get; set; } = new();
    public List<string> Errors { get; } = new();
}

internal sealed class SystemInfo
{
    public string MachineName { get; set; } = "";
    public string UserName { get; set; } = "";
    public string OsVersion { get; set; } = "";
    public DateTime? InstallDate { get; set; }
    public DateTime? LastBoot { get; set; }
    public bool IsAdmin { get; set; }
    public List<string> VmIndicators { get; set; } = new();
}

internal sealed class Detection
{
    public string Type { get; set; } = "";       // memory | sha1
    public string Value { get; set; } = "";
    public string Client { get; set; } = "";
    public long StringId { get; set; }
    // memory detections
    public string? Process { get; set; }
    public string? Kind { get; set; }
    public int? Pid { get; set; }
    public string? Encoding { get; set; }
    public string? Address { get; set; }
    public int? Hits { get; set; }
    /// <summary>Text around the hits in memory (often the full path or the DPS entry).</summary>
    public List<string>? Contexts { get; set; }
    // sha1 detections
    public string? Path { get; set; }
    public string? Source { get; set; }
}

/// <summary>Heuristic alert: not a signature match, a trace the staff should look at.</summary>
internal sealed class Finding
{
    public string Severity { get; set; } = "info";   // high | medium | low | info
    public string Category { get; set; } = "";
    public string Title { get; set; } = "";
    public string? Detail { get; set; }
    public string? Path { get; set; }
    public DateTime? Time { get; set; }

    public static int Rank(string severity) => severity switch
    {
        "high" => 3, "medium" => 2, "low" => 1, _ => 0,
    };
}

internal sealed class ProcessScan
{
    public string Name { get; set; } = "";
    public string Kind { get; set; } = "";
    public int? Pid { get; set; }
    /// <summary>ok | not_found | not_running | service_stopped | access_denied | error</summary>
    public string Status { get; set; } = "ok";
    public int Regions { get; set; }
    public long BytesScanned { get; set; }
    public int FailedReads { get; set; }
    public long DurationMs { get; set; }
    public string? Error { get; set; }
}

internal sealed class Sha1Summary
{
    public int FilesHashed { get; set; }
    public int FilesSkipped { get; set; }
    public Dictionary<string, int> Sources { get; set; } = new();
}

internal sealed class ExecutionTrace
{
    public string Name { get; set; } = "";
    public string? Path { get; set; }
    /// <summary>PE compile date as stored by DPS (yyyy/MM/dd:HH:mm:ss): usable as a DPS signature.</summary>
    public string? Compiled { get; set; }
    public List<string> Sources { get; set; } = new();
    public bool? Exists { get; set; }
    public bool? Signed { get; set; }
}

internal sealed class FileEvent
{
    public DateTime Time { get; set; }
    /// <summary>created | renamed | deleted</summary>
    public string Action { get; set; } = "";
    public string Name { get; set; } = "";
    public string? OldName { get; set; }
    /// <summary>Folder of the file, null when the folder itself no longer exists.</summary>
    public string? Folder { get; set; }
    public string Drive { get; set; } = "";

    public string FullPath => Folder is null ? $"(dossier supprimé)\\{Name}" : $"{Folder.TrimEnd('\\')}\\{Name}";
}

internal sealed class UsbDevice
{
    public string Name { get; set; } = "";
    public string InstanceId { get; set; } = "";
    public string? Serial { get; set; }
    public DateTime? FirstInstalled { get; set; }
    public DateTime? LastArrival { get; set; }
    public DateTime? LastRemoval { get; set; }
    public bool Present { get; set; }
}

internal sealed class DriverInfo
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public bool Loaded { get; set; }
    public bool? Signed { get; set; }
    public bool? Exists { get; set; }
    public DateTime? Installed { get; set; }
}

internal sealed class SecurityState
{
    public string BootOptions { get; set; } = "";
    public bool TestSigning { get; set; }
    public bool IntegrityChecksDisabled { get; set; }
    public bool KernelDebug { get; set; }
    public bool? SecureBoot { get; set; }
    public bool? MemoryIntegrity { get; set; }
    public bool? VulnerableDriverBlocklist { get; set; }
    /// <summary>Virtualization-based security running (null = unknown).</summary>
    public bool? Vbs { get; set; }
    /// <summary>Hypervisor launch: Auto/On, Off, or null if unknown. kdmapper needs it Off.</summary>
    public string? HypervisorLaunch { get; set; }
    public bool? DefenderRealtime { get; set; }
    public bool? DefenderExclusionsReadable { get; set; }
    public List<string> DefenderExclusions { get; set; } = new();
    /// <summary>Start time of DPS, PcaSvc, EventLog, SysMain and explorer.exe.</summary>
    public Dictionary<string, DateTime> ServiceStarts { get; set; } = new();
}

internal sealed class DeepSummary
{
    public long FilesSeen { get; set; }
    public long ExecutablesChecked { get; set; }
    public int ProcessesScanned { get; set; }
    public long MemoryScanned { get; set; }
    public long FilesDurationMs { get; set; }
    public long MemoryDurationMs { get; set; }
}

internal sealed class RecycledFile
{
    public string OriginalPath { get; set; } = "";
    public string StoredPath { get; set; } = "";
    public DateTime? Deleted { get; set; }
}

internal sealed class UserAssistEntry
{
    public string Path { get; set; } = "";
    public int RunCount { get; set; }
    public DateTime? LastRun { get; set; }
}

internal sealed class InstalledApp
{
    public string Name { get; set; } = "";
    public string? Publisher { get; set; }
    public string? Location { get; set; }
    public DateTime? Installed { get; set; }
    public DateTime? Uninstalled { get; set; }
}

internal sealed class CommandTrace
{
    /// <summary>PowerShell | Win+R</summary>
    public string Source { get; set; } = "";
    public string Command { get; set; } = "";
    public string Reason { get; set; } = "";
    public string Severity { get; set; } = "medium";
}

internal sealed record BamEntry(string Path, DateTime LastRun, string UserSid);


internal sealed class RecycleBinInfo
{
    public DateTime? LastModified { get; set; }
}
