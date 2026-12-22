using System.Text;
using System.Text.RegularExpressions;

namespace Veritas.Scanner;

/// <summary>
/// Lists every program recorded in the memory of the DPS and PcaSvc services, without knowing
/// anything about it beforehand: DPS keeps "!!name.exe!yyyy/MM/dd:HH:mm:ss!" entries (name and PE
/// compile date), PcaSvc keeps full paths. Both survive the deletion of the file until the service
/// or the PC restarts.
/// </summary>
internal static partial class TraceExtractor
{
    public const int MaxTraces = 1000;

    [GeneratedRegex(@"!!([^!\x00-\x1f]{1,255}?)!(\d{4}/\d{2}/\d{2}:\d{2}:\d{2}:\d{2})!")]
    private static partial Regex DpsEntry();

    /// <summary>
    /// A drive or device path ending in an executable extension. The tempered token stops a match from
    /// running over an earlier ".exe" glued to the next field ("…\\Host.exeX_1.0\\Device\\…\\Cheat.exe").
    /// </summary>
    [GeneratedRegex(@"(?:[A-Za-z]:|\\Device\\HarddiskVolume\d+)\\(?:(?!\.(?:exe|dll|sys|bat|cmd|ps1|jar|scr)[A-Za-z0-9_])[^\x00-\x1f<>:""|?*]){1,250}?\.(?:exe|dll|sys|bat|cmd|ps1|jar|scr)(?![A-Za-z0-9_])",
        RegexOptions.IgnoreCase)]
    private static partial Regex ExecutablePath();

    /// <summary>Reads the memory of one service and adds what it finds to <paramref name="traces"/>.</summary>
    public static ProcessScan Extract(int pid, string source, Dictionary<string, ExecutionTrace> traces, Dictionary<string, string> devices)
    {
        var scan = new ProcessScan { Name = $"{source} (traces d'exécution)", Kind = "service", Pid = pid };
        using var handle = ProcessMemory.Open(pid, scan);
        if (handle is null) return scan;

        var buffer = GC.AllocateUninitializedArray<byte>(ProcessMemory.ChunkSize);
        ProcessMemory.Walk(handle, buffer, scan, (_, length, _) =>
        {
            Collect(Encoding.Unicode.GetString(buffer, 0, length & ~1), source, traces, devices);
            Collect(Encoding.Latin1.GetString(buffer, 0, length), source, traces, devices);
        });
        return scan;
    }

    private static void Collect(string text, string source, Dictionary<string, ExecutionTrace> traces, Dictionary<string, string> devices)
    {
        foreach (Match m in DpsEntry().Matches(text))
        {
            // An entry can chain several fields (host app, package name, image path):
            // the compile date belongs to the last executable path of the entry.
            string raw = m.Groups[1].Value.Trim();
            var paths = ExecutablePath().Matches(raw);
            string? path = paths.Count > 0 ? Forensics.ToDosPath(paths[^1].Value, devices) : null;
            string name = Path.GetFileName(path ?? raw);
            if (!LooksValid(path ?? name)) continue;
            var trace = Get(traces, name, path);
            trace.Compiled ??= m.Groups[2].Value;
            AddSource(trace, source);
        }
        foreach (Match m in ExecutablePath().Matches(text))
        {
            string path = Forensics.ToDosPath(m.Value, devices);
            if (!LooksValid(path)) continue;
            AddSource(Get(traces, Path.GetFileName(path), path), source);
        }
    }

    /// <summary>
    /// Rejects strings from half-overwritten memory: replacement characters, CJK / symbol noise,
    /// control characters. (Unknown drive letters are kept: a USB key may have been unplugged.)
    /// </summary>
    private static bool LooksValid(string path)
    {
        if (path.Length < 5) return false;
        foreach (char c in path)
            if (c == '\uFFFD' || c > 0x24F || char.IsControl(c)) return false;
        return true;
    }

    /// <summary>
    /// Merges DPS name-only entries into the PcaSvc entry with the same file name, drops Windows
    /// components, and checks whether each file still exists and is signed.
    /// </summary>
    public static List<ExecutionTrace> Finalize(Dictionary<string, ExecutionTrace> traces)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        var withPath = traces.Values.Where(t => t.Path is not null)
            .GroupBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        var result = new List<ExecutionTrace>();
        foreach (var t in traces.Values)
        {
            if (t.Path is null && withPath.TryGetValue(t.Name, out var same))
            {
                foreach (var w in same)
                {
                    w.Compiled ??= t.Compiled;
                    foreach (var s in t.Sources) AddSource(w, s);
                }
                continue;
            }
            if (t.Path is not null && t.Path.StartsWith(windows, StringComparison.OrdinalIgnoreCase)
                && !t.Path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)) continue;
            if (t.Name.StartsWith("AslLog_", StringComparison.OrdinalIgnoreCase)) continue; // PcaSvc's own log files
            result.Add(t);
        }

        foreach (var t in result.Where(t => t.Path is not null))
        {
            // Store apps (WindowsApps) cannot be listed, even by an administrator: existence is unknown.
            if (t.Path!.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase)) continue;
            t.Exists = File.Exists(t.Path);
            if (t.Exists == true) t.Signed = Authenticode.IsSigned(t.Path);
        }

        return result
            .OrderBy(t => t.Exists == false ? 0 : 1)           // deleted programs first
            .ThenBy(t => t.Path ?? t.Name, StringComparer.OrdinalIgnoreCase)
            .Take(MaxTraces)
            .ToList();
    }

    private static ExecutionTrace Get(Dictionary<string, ExecutionTrace> traces, string name, string? path)
    {
        string key = (path ?? "name:" + name).ToLowerInvariant();
        if (!traces.TryGetValue(key, out var trace))
        {
            trace = new ExecutionTrace { Name = name, Path = path };
            traces[key] = trace;
        }
        return trace;
    }

    private static void AddSource(ExecutionTrace trace, string source)
    {
        if (!trace.Sources.Contains(source)) trace.Sources.Add(source);
    }
}
