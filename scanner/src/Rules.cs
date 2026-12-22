using System.Reflection;
using System.Text.Json;

namespace Veritas.Scanner;

/// <summary>Detection rules shipped inside Veritas.exe (rules/rules.json) and updatable from GitHub.</summary>
internal sealed class RuleSet
{
    public string Version { get; set; } = "0";
    public List<SignatureRule> Signatures { get; set; } = new();
    public List<MemoryRule> Memory { get; set; } = new();
    public KeywordRules Keywords { get; set; } = new();
    public List<string> TraceCleaners { get; set; } = new();
    /// <summary>
    /// Legitimate programs cheats like to impersonate: exe name -> folder fragments of its real install.
    /// A file with this name outside those folders is a disguised program.
    /// </summary>
    public Dictionary<string, List<string>> KnownApps { get; set; } = new();
    /// <summary>Drivers abused to load unsigned kernel code (kdmapper and friends).</summary>
    public KeywordRules VulnerableDrivers { get; set; } = new();
    /// <summary>Hardware IDs of FPGA / USB3 chips used by DMA cheat cards.</summary>
    public List<HardwareRule> DmaDevices { get; set; } = new();
    /// <summary>Domains of cheat shops and loader licensing services, matched against the DNS cache.</summary>
    public KeywordRules Domains { get; set; } = new();
    /// <summary>Strings found in the memory of cheat loaders (licensing libraries such as KeyAuth).</summary>
    public List<string> LoaderMarkers { get; set; } = new();
    /// <summary>RAM disk / image mounting software: a cheat run from a RAM disk leaves nothing on disk.</summary>
    public List<string> RamDiskSoftware { get; set; } = new();
    /// <summary>Names of modified Windows builds (AtlasOS, ReviOS…) found in the OEM / owner information.</summary>
    public List<string> ModifiedOsMarkers { get; set; } = new();
    /// <summary>Anti-cheat drivers: a system that blocks them is preparing to cheat.</summary>
    public List<string> AnticheatDrivers { get; set; } = new();
    /// <summary>Tools that build stripped Windows images (Dism++, NTLite…), used to make "clean" OSes for checks.</summary>
    public List<string> OsBuilderTools { get; set; } = new();
    /// <summary>File-name prefixes of other PC-check tools (Ocean, Detect, Echo…): reported once as context, never as cheats.</summary>
    public List<string> PcCheckTools { get; set; } = new();
    /// <summary>Publishers that always sign their software: an unsigned exe claiming one of them is disguised.</summary>
    public List<string> TrustedVendors { get; set; } = new();
    /// <summary>Discord install folders (under %LocalAppData%) searched for files that are not Discord's.</summary>
    public List<string> DiscordFolders { get; set; } = new();
}

internal sealed class HardwareRule
{
    /// <summary>Prefix of the device instance id, e.g. PCI\VEN_10EE</summary>
    public string Id { get; set; } = "";
    public string Label { get; set; } = "";
}

/// <summary>Same three signatures as the String Builder: SHA-1, DPS string, PcaSvc string.</summary>
internal sealed class SignatureRule
{
    public string Client { get; set; } = "";
    public string? Sha1 { get; set; }
    public string? Dps { get; set; }
    public string? Pcasvc { get; set; }
}

internal sealed class MemoryRule
{
    public string Process { get; set; } = "";
    public string Kind { get; set; } = "process";
    public List<DetectionString> Strings { get; set; } = new();
}

internal sealed class KeywordRules
{
    /// <summary>Names of known cheats: a hit is a strong signal.</summary>
    public List<string> High { get; set; } = new();
    /// <summary>Generic cheat vocabulary: worth a look, can be a false positive.</summary>
    public List<string> Medium { get; set; } = new();
}

internal static class Rules
{
    public static string UserRulesPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Veritas", "rules.json");

    public static string RulesUrl =>
        typeof(Rules).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "RulesUrl")?.Value ?? "";

    /// <summary>Loads the newest of the embedded rules and the downloaded ones.</summary>
    public static RuleSet Load(List<string> errors)
    {
        RuleSet embedded;
        using (var stream = typeof(Rules).Assembly.GetManifestResourceStream("rules.json"))
        {
            embedded = stream is null
                ? new RuleSet()
                : JsonSerializer.Deserialize(stream, Json.Rules) ?? new RuleSet();
        }

        if (!File.Exists(UserRulesPath)) return embedded;
        try
        {
            var downloaded = JsonSerializer.Deserialize(File.ReadAllText(UserRulesPath), Json.Rules);
            if (downloaded is not null && string.CompareOrdinal(downloaded.Version, embedded.Version) > 0)
                return downloaded;
        }
        catch (Exception e) { errors.Add($"Règles téléchargées illisibles, règles intégrées utilisées : {e.Message}"); }
        return embedded;
    }

    /// <summary>Downloads the latest rules. Returns a message for the user.</summary>
    public static async Task<(bool Updated, string Message)> UpdateAsync(TimeSpan timeout)
    {
        if (string.IsNullOrEmpty(RulesUrl)) return (false, "Aucune adresse de mise à jour configurée.");
        try
        {
            using var http = new HttpClient { Timeout = timeout };
            http.DefaultRequestHeaders.UserAgent.ParseAdd($"Veritas/{Program.Version}");
            string json = await http.GetStringAsync(RulesUrl);
            var remote = JsonSerializer.Deserialize(json, Json.Rules)
                         ?? throw new JsonException("fichier vide");
            var current = Load(new List<string>());
            if (string.CompareOrdinal(remote.Version, current.Version) <= 0)
                return (false, $"Règles déjà à jour (version {current.Version}).");
            Directory.CreateDirectory(Path.GetDirectoryName(UserRulesPath)!);
            await File.WriteAllTextAsync(UserRulesPath, json);
            return (true, $"Règles mises à jour : version {remote.Version}.");
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or JsonException or IOException)
        {
            return (false, $"Mise à jour impossible ({e.Message}).");
        }
    }

    /// <summary>
    /// Builds the list of processes and strings to search: what the panel sent (if any)
    /// plus the built-in signatures and memory rules, without duplicates.
    /// </summary>
    public static ScanConfig Merge(RuleSet rules, ScanConfig? panel)
    {
        var config = new ScanConfig { CheckId = panel?.CheckId ?? 0, Label = panel?.Label ?? "" };
        var byName = new Dictionary<string, ProcessTarget>(StringComparer.OrdinalIgnoreCase);

        ProcessTarget Target(string name, string kind)
        {
            if (!byName.TryGetValue(name, out var t))
            {
                t = new ProcessTarget { Name = name, Kind = kind };
                byName[name] = t;
                config.Processes.Add(t);
            }
            return t;
        }
        void Add(string process, string kind, string? value, string client, long id = 0)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            var t = Target(process, kind);
            if (t.Strings.Any(s => s.Value.Equals(value, StringComparison.OrdinalIgnoreCase))) return;
            t.Strings.Add(new DetectionString { Id = id, Value = value.Trim(), Client = client });
        }

        foreach (var p in panel?.Processes ?? new List<ProcessTarget>())
            foreach (var s in p.Strings) Add(p.Name, p.Kind, s.Value, s.Client, s.Id);

        foreach (var sig in rules.Signatures)
        {
            Add("DPS", "service", sig.Dps, sig.Client);
            Add("PcaSvc", "service", sig.Pcasvc, sig.Client);
            Add("SHA1", "sha1", sig.Sha1?.ToLowerInvariant(), sig.Client);
        }
        foreach (var m in rules.Memory)
            foreach (var s in m.Strings) Add(m.Process, m.Kind, s.Value, s.Client);

        return config;
    }
}
