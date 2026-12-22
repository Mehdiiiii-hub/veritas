using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Text;

namespace Veritas.Scanner;

/// <summary>
/// The slow, thorough part of a scan:
///  - every file of every drive (Windows excepted): PE headers compared with the DPS / PcaSvc signatures,
///    executables hidden behind a harmless extension, executables in the recycle bin, names to check;
///  - the memory of every process: known cheat names, and PE images loaded by hand (injected code).
/// </summary>
internal sealed unsafe class DeepScan(ScanReport report, ScanConfig config, RuleSet rules)
{
    private static readonly string[] ExecutableExtensions = { ".exe", ".dll", ".sys", ".scr" };

    /// <summary>Extensions that never legitimately hold a Windows executable.</summary>
    private static readonly string[] DisguiseExtensions =
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".txt", ".log", ".pdf", ".mp3", ".mp4", ".wav", ".mkv",
        ".doc", ".docx", ".xls", ".xlsx", ".json", ".ini", ".cfg", ".xml", ".csv", ".ttf", ".otf",
    };

    private static readonly string[] SkippedFolderNames =
        { "System Volume Information", "$WinREAgent", "Windows.old", "node_modules", ".git", "$SysReset", "Config.Msi" };

    /// <summary>Processes never read: Windows security / credentials, antivirus, anti-cheats, the game.</summary>
    private static readonly string[] UntouchedProcesses =
    {
        "lsass", "csrss", "smss", "wininit", "winlogon", "services", "Registry", "Memory Compression", "System", "Idle",
        "MsMpEng", "NisSrv", "SecurityHealthService", "MpDefenderCoreService", "svchost", "explorer",
        "vgc", "vgtray", "EasyAntiCheat", "EasyAntiCheat_EOS", "BEService", "FACEIT", "faceitservice",
    };

    private readonly string _windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
    private readonly string _windowsTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp") + "\\";
    private readonly string[] _programFiles = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        }
        .Where(p => !string.IsNullOrEmpty(p)).Select(p => p.TrimEnd('\\') + "\\").ToArray();

    // ------------------------------------------------------------------ files

    /// <summary>Walks every drive. Adds executables outside Windows / Program Files to <paramref name="candidates"/> for hashing.</summary>
    public void Files(Dictionary<string, string> candidates)
    {
        var summary = report.Deep ??= new DeepSummary();
        var clock = Stopwatch.StartNew();
        var dps = StringsOf("DPS");
        var pcasvc = StringsOf("PcaSvc");
        var extra = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hidden = new ConcurrentBag<string>();
        var recycled = new ConcurrentBag<RecycledFile>();
        var detections = new ConcurrentBag<Detection>();
        long seen = 0, executables = 0;
        var lastPrint = Stopwatch.StartNew();
        object printLock = new();

        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (!drive.IsReady || drive.DriveType is not (DriveType.Fixed or DriveType.Removable)) continue;
            }
            catch (IOException) { continue; }

            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline,
                ReturnSpecialDirectories = false,
            };
            var files = new FileSystemEnumerable<(string Path, long Size)>(drive.RootDirectory.FullName,
                (ref FileSystemEntry e) => (e.ToFullPath(), e.Length), options)
            {
                ShouldRecursePredicate = (ref FileSystemEntry e) => ShouldEnter(e.ToFullPath(), e.FileName),
                ShouldIncludePredicate = (ref FileSystemEntry e) => !e.IsDirectory && IsInteresting(e.FileName),
            };

            Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = 4 }, file =>
            {
                long n = Interlocked.Increment(ref seen);
                if (lastPrint.ElapsedMilliseconds > 1500)
                {
                    lock (printLock)
                    {
                        if (lastPrint.ElapsedMilliseconds > 1500)
                        {
                            Ui.Status($"Fichiers analysés : {n:N0}  ({drive.Name})");
                            lastPrint.Restart();
                        }
                    }
                }
                try
                {
                    AnalyzeFile(file.Path, file.Size, dps, pcasvc, extra, hidden, recycled, detections, ref executables);
                }
                catch { /* locked, vanished or unreadable file */ }
            });
        }
        Ui.Status("");

        foreach (var (path, source) in extra) candidates.TryAdd(path, source);
        report.HiddenExecutables = hidden.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
        report.RecycledExecutables = recycled.OrderByDescending(r => r.Deleted ?? DateTime.MinValue).ToList();
        report.Detections.AddRange(detections);
        summary.FilesSeen = seen;
        summary.ExecutablesChecked = executables;
        summary.FilesDurationMs = clock.ElapsedMilliseconds;
    }

    private void AnalyzeFile(string path, long size,
        IReadOnlyDictionary<string, DetectionString> dps, IReadOnlyDictionary<string, DetectionString> pcasvc,
        ConcurrentDictionary<string, string> extra, ConcurrentBag<string> hidden, ConcurrentBag<RecycledFile> recycled,
        ConcurrentBag<Detection> detections, ref long executables)
    {
        string ext = Path.GetExtension(path);
        bool underWindows = path.StartsWith(_windows, StringComparison.OrdinalIgnoreCase)
                            && !path.StartsWith(_windowsTemp, StringComparison.OrdinalIgnoreCase);
        if (underWindows) return;
        bool underProgramFiles = _programFiles.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase));

        if (ExecutableExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase))
        {
            Interlocked.Increment(ref executables);
            if (!underProgramFiles && size <= 64L * 1024 * 1024) extra.TryAdd(path, "Disque");

            if ((dps.Count > 0 || pcasvc.Count > 0) && TryReadPeHeader(path, out uint timeDateStamp, out uint sizeOfImage))
            {
                string dpsString = DateTimeOffset.FromUnixTimeSeconds(timeDateStamp).UtcDateTime
                    .ToString("yyyy/MM/dd:HH:mm:ss", CultureInfo.InvariantCulture);
                string pcaString = sizeOfImage.ToString("x8");
                var matches = new List<(string Kind, DetectionString S)>();
                if (dps.TryGetValue(dpsString, out var d)) matches.Add(("DPS", d));
                if (pcasvc.TryGetValue(pcaString, out var p)) matches.Add(("PcaSvc", p));
                if (matches.Count > 0)
                {
                    detections.Add(new Detection
                    {
                        Type = "pe",
                        StringId = matches[0].S.Id,
                        Client = matches[0].S.Client,
                        Value = string.Join(" + ", matches.Select(m => $"{m.Kind} {m.S.Value}")),
                        Path = path,
                        Source = "Fichier sur le disque (en-tête PE)",
                    });
                }
            }

            if (Path.GetFileName(path).StartsWith("$R", StringComparison.OrdinalIgnoreCase)
                && path.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase))
            {
                recycled.Add(ReadRecycleInfo(path));
            }
            return;
        }

        // Harmless-looking extension: is it really an executable?
        if (!underProgramFiles && size >= 1024 && size <= 512L * 1024 * 1024 && TryReadPeHeader(path, out _, out _))
            hidden.Add(path);
    }

    private Dictionary<string, DetectionString> StringsOf(string process)
    {
        var dict = new Dictionary<string, DetectionString>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in config.Processes.Where(p => p.Name.Equals(process, StringComparison.OrdinalIgnoreCase)))
            foreach (var s in target.Strings) dict.TryAdd(s.Value.Trim(), s);
        return dict;
    }

    private bool ShouldEnter(string path, ReadOnlySpan<char> name)
    {
        foreach (var skipped in SkippedFolderNames)
            if (name.Equals(skipped, StringComparison.OrdinalIgnoreCase)) return false;
        string withSlash = path.TrimEnd('\\') + "\\";
        if (withSlash.Equals(_windows, StringComparison.OrdinalIgnoreCase)) return true;          // to reach Windows\Temp
        if (withSlash.StartsWith(_windows, StringComparison.OrdinalIgnoreCase))
            return withSlash.StartsWith(_windowsTemp, StringComparison.OrdinalIgnoreCase);
        return true;
    }

    private static bool IsInteresting(ReadOnlySpan<char> name)
    {
        var ext = Path.GetExtension(name);
        foreach (var e in ExecutableExtensions) if (ext.Equals(e, StringComparison.OrdinalIgnoreCase)) return true;
        foreach (var e in DisguiseExtensions) if (ext.Equals(e, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    /// <summary>Reads TimeDateStamp and SizeOfImage from a file's PE header; false if it is not a PE file.</summary>
    public static bool TryReadPeHeader(string path, out uint timeDateStamp, out uint sizeOfImage)
    {
        timeDateStamp = sizeOfImage = 0;
        Span<byte> buffer = stackalloc byte[4096];
        int read;
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.None))
            read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
        if (read < 64 || buffer[0] != (byte)'M' || buffer[1] != (byte)'Z') return false;
        int pe = BitConverter.ToInt32(buffer[0x3C..]);
        if (pe <= 0 || pe + 24 + 60 > read) return false;
        if (buffer[pe] != (byte)'P' || buffer[pe + 1] != (byte)'E' || buffer[pe + 2] != 0 || buffer[pe + 3] != 0) return false;
        timeDateStamp = BitConverter.ToUInt32(buffer[(pe + 8)..]);
        ushort magic = BitConverter.ToUInt16(buffer[(pe + 24)..]);
        if (magic != 0x10b && magic != 0x20b) return false;
        sizeOfImage = BitConverter.ToUInt32(buffer[(pe + 24 + 56)..]);
        return true;
    }

    /// <summary>$Rxxxxxx.exe holds the file, $Ixxxxxx.exe its original path and deletion time.</summary>
    private static RecycledFile ReadRecycleInfo(string storedPath)
    {
        var info = new RecycledFile { StoredPath = storedPath, OriginalPath = Path.GetFileName(storedPath) };
        try
        {
            string metadata = Path.Combine(Path.GetDirectoryName(storedPath)!, "$I" + Path.GetFileName(storedPath)[2..]);
            byte[] data = File.ReadAllBytes(metadata);
            if (data.Length < 24) return info;
            long version = BitConverter.ToInt64(data, 0);
            info.Deleted = DateTime.FromFileTimeUtc(BitConverter.ToInt64(data, 16));
            if (version >= 2 && data.Length >= 28)
            {
                int chars = BitConverter.ToInt32(data, 24);
                int bytes = Math.Min(chars * 2, data.Length - 28);
                info.OriginalPath = Encoding.Unicode.GetString(data, 28, Math.Max(0, bytes)).TrimEnd('\0');
            }
            else
            {
                info.OriginalPath = Encoding.Unicode.GetString(data, 24, Math.Min(520, data.Length - 24)).Split('\0')[0];
            }
        }
        catch { /* no metadata file */ }
        return info;
    }

    // ------------------------------------------------------------------ memory of every process

    public void Memory()
    {
        var summary = report.Deep ??= new DeepSummary();
        var clock = Stopwatch.StartNew();
        var keywords = rules.Keywords.High.Where(k => k.Length >= MemoryScanner.MinStringLength)
            .Select(k => new DetectionString { Value = k, Client = k })
            .Concat(rules.LoaderMarkers.Where(k => k.Length >= MemoryScanner.MinStringLength)
                .Select(k => new DetectionString { Value = k, Client = "loader" }))
            .ToList();
        var scanner = keywords.Count > 0 ? new MemoryScanner(keywords) : null;
        int self = Environment.ProcessId;

        var processes = Process.GetProcesses();
        try
        {
            int done = 0;
            static string NameOf(Process p) { try { return p.ProcessName; } catch { return ""; } } // the process may exit meanwhile
            foreach (var process in processes.OrderBy(NameOf, StringComparer.OrdinalIgnoreCase))
            {
                done++;
                string name = NameOf(process);
                if (name.Length == 0) continue;
                if (process.Id <= 4 || process.Id == self) continue;
                if (UntouchedProcesses.Any(u => name.Equals(u, StringComparison.OrdinalIgnoreCase))) continue;
                if (name.StartsWith("FiveM", StringComparison.OrdinalIgnoreCase) || name.StartsWith("GTA5", StringComparison.OrdinalIgnoreCase)) continue;
                Ui.Status($"Mémoire des processus : {done}/{processes.Length}  ({name})");
                try { ScanProcess(process, name, scanner, summary); }
                catch (Exception e) { report.Errors.Add($"Mémoire de {name}.exe : {Crash.Describe(e)}"); }
            }
        }
        finally
        {
            foreach (var p in processes) p.Dispose();
            Ui.Status("");
        }
        summary.MemoryDurationMs = clock.ElapsedMilliseconds;
    }

    private static readonly string[] ChatOrBrowser =
        { "discord", "chrome", "msedge", "firefox", "opera", "brave", "vivaldi", "telegram", "whatsapp", "spotify" };

    /// <summary>One process; any error here only skips this process.</summary>
    private void ScanProcess(Process process, string name, MemoryScanner? scanner, DeepSummary summary)
    {
                FindInjectedImages(process.Id, name);
                if (scanner is null) return;

                var (scan, hits) = scanner.Scan(process.Id, name + ".exe", "process");
                if (scan.Status != "ok") return;
                summary.ProcessesScanned++;
                summary.MemoryScanned += scan.BytesScanned;
                foreach (var hit in hits)
                {
                    var contexts = (hit.Contexts ?? new()).Where(c => Heuristics.ContainsWord(c, hit.Value)).ToList();
                    if (contexts.Count == 0) continue;
                    if (hit.Client == "loader")
                    {
                        report.Findings.Add(new Finding
                        {
                            Severity = "medium",
                            Category = "Loader",
                            Title = $"{name}.exe utilise {hit.Value} (système de licence des loaders de cheats)",
                            Detail = "Contexte : " + string.Join(" | ", contexts)
                                     + ". KeyAuth est très utilisé par les loaders de cheats, mais aussi par d'autres petits logiciels : identifie le programme.",
                            Path = Native.ProcessImagePath(process.Id),
                        });
                        continue;
                    }
                    // Discord and browsers hold chat messages and web pages: a cheat name there is usually just text.
                    bool chatOrWeb = ChatOrBrowser.Any(b => name.StartsWith(b, StringComparison.OrdinalIgnoreCase));
                    bool withPath = contexts.Any(c => c.Contains(":\\") && c.Contains(".exe", StringComparison.OrdinalIgnoreCase));
                    report.Findings.Add(new Finding
                    {
                        Severity = chatOrWeb && !withPath ? "low" : "medium",
                        Category = "Mémoire",
                        Title = $"« {hit.Value} » trouvé dans la mémoire de {name}.exe",
                        Detail = "Contexte : " + string.Join(" | ", contexts)
                                 + (chatOrWeb ? $". {name} affiche des messages et des pages web : c'est souvent une discussion ou un site, regarde le contexte."
                                              : ". Peut venir d'une page web ou d'un message : regarde le contexte."),
                        Path = contexts.FirstOrDefault(c => c.Contains('\\')),
                    });
                }
    }

    /// <summary>
    /// A full PE image (MZ + PE header) in private executable memory was not loaded by Windows:
    /// it was mapped by hand, which is how injected cheats and loaders hide from the module list.
    /// </summary>
    private void FindInjectedImages(int pid, string name)
    {
        using var handle = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ, false, (uint)pid);
        if (handle.IsInvalid) return;

        const uint Executable = 0x10 | 0x20 | 0x40 | 0x80; // PAGE_EXECUTE*
        nuint mbiSize = (nuint)Marshal.SizeOf<Native.MEMORY_BASIC_INFORMATION>();
        byte* header = stackalloc byte[1024];
        nint address = 0;
        int found = 0;
        while (found < 5 && Native.VirtualQueryEx(handle, address, out var mbi, mbiSize) != 0)
        {
            nint end = mbi.BaseAddress + (nint)mbi.RegionSize;
            if (mbi.State == Native.MEM_COMMIT && mbi.Type == Native.MEM_PRIVATE
                && (mbi.Protect & Executable) != 0 && (mbi.Protect & Native.PAGE_GUARD) == 0
                && (long)mbi.RegionSize >= 4096
                && Native.ReadProcessMemory(handle, mbi.BaseAddress, header, 1024, out nuint read) && read >= 512
                && header[0] == 'M' && header[1] == 'Z')
            {
                int pe = *(int*)(header + 0x3C);
                if (pe > 0 && pe + 4 <= (int)read && header[pe] == 'P' && header[pe + 1] == 'E' && header[pe + 2] == 0 && header[pe + 3] == 0)
                {
                    found++;
                    report.Findings.Add(new Finding
                    {
                        Severity = "high",
                        Category = "Injection",
                        Title = $"Exécutable chargé à la main dans {name}.exe",
                        Detail = $"Image PE complète en mémoire privée exécutable à 0x{mbi.BaseAddress:X} ({(long)mbi.RegionSize / 1024} Ko), "
                                 + "absente de la liste des modules : technique des cheats injectés (manual mapping). "
                                 + "Certains logiciels protégés (DRM, anti-copie) font pareil : identifie le programme.",
                    });
                }
            }
            if (end <= address) break;
            address = end;
        }
    }
}
