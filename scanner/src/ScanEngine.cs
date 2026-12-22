using System.Diagnostics;

namespace Veritas.Scanner;

/// <summary>Runs every step of a scan and builds the report.</summary>
/// <param name="config">Processes and strings to search (panel config merged with the built-in rules).</param>
/// <param name="rules">Built-in rules, for the heuristics.</param>
/// <param name="mode">"scan" (local report) or "check" (sent to the panel).</param>
/// <param name="deep">Also sweep every file of every drive and the memory of every process (minutes instead of seconds).</param>
internal sealed class ScanEngine(ScanConfig config, RuleSet rules, string mode, bool deep)
{
    private ScanReport? _report;

    public ScanReport Run()
    {
        var report = _report = new ScanReport
        {
            ScannerVersion = Program.Version,
            Mode = mode,
            RulesVersion = rules.Version,
            StartedAt = DateTime.UtcNow,
        };
        var clock = Stopwatch.StartNew();

        // SeDebugPrivilege lets an elevated process open service hosts (svchost.exe).
        try { Process.EnterDebugMode(); }
        catch (Exception e) { report.Errors.Add($"SeDebugPrivilege : {e.Message}"); }

        Ui.Step("Informations système… ");
        report.System = Forensics.CollectSystemInfo(report.Errors);
        Ui.Ok();

        ScanSignatures(report);
        ScanKeywordsInExplorer(report);
        var candidates = CollectArtefacts(report);
        var sweep = new DeepScan(report, config, rules);
        if (deep)
        {
            Ui.Step("Analyse de tous les fichiers de tous les disques (plusieurs minutes)…\n");
            Safe("analyse des fichiers", () => sweep.Files(candidates));
            Ui.Step("");
            Ui.Ok($"{report.Deep!.FilesSeen:N0} fichiers vus, {report.Deep.ExecutablesChecked:N0} exécutables, "
                  + $"{report.HiddenExecutables.Count} caché(s), {report.RecycledExecutables.Count} dans la corbeille, "
                  + $"en {report.Deep.FilesDurationMs / 1000} s");
        }
        Safe("SHA-1", () => HashCandidates(report, candidates));
        Safe("traces DPS/PcaSvc", () => ExtractExecutionTraces(report));
        Safe("journal NTFS", () => ReadFileJournal(report));
        Safe("état du système", () => CollectSystemState(report));
        Ui.Step("Loaders, DLL proxy FiveM, commandes de bypass, UserAssist, cache DNS… ");
        Safe("traces supplémentaires", () => new ExtraTraces(report, rules).Collect());
        Ui.Ok($"{report.UserAssist.Count} programmes lancés (UserAssist), {report.Commands.Count} commande(s) suspecte(s)");
        if (deep)
        {
            Ui.Step("Mémoire de tous les processus (noms de cheats, code injecté)…\n");
            Safe("mémoire des processus", sweep.Memory);
            Ui.Step("");
            Ui.Ok($"{report.Deep!.ProcessesScanned} processus, {report.Deep.MemoryScanned / (1024 * 1024):N0} Mo en {report.Deep.MemoryDurationMs / 1000} s");
        }

        Ui.Step("Analyse des traces (services, journaux, FiveM, exécutions)… ");
        Safe("analyse des traces", () => new Heuristics(report, rules).Run(candidates));
        Ui.Ok($"{report.Findings.Count(f => f.Severity != "info")} alerte(s)");

        report.Findings.Sort((a, b) =>
        {
            int bySeverity = Finding.Rank(b.Severity).CompareTo(Finding.Rank(a.Severity));
            return bySeverity != 0 ? bySeverity : Nullable.Compare(b.Time, a.Time);
        });
        Safe("chronologie", () => report.Timeline = Timeline.Build(report));
        report.FinishedAt = DateTime.UtcNow;
        report.DurationMs = clock.ElapsedMilliseconds;
        report.Verdict = ComputeVerdict(report);
        return report;
    }

    /// <summary>Same rules as the panel: detected > suspect > incomplete > clean.</summary>
    /// <summary>A bug in one step must not kill the whole scan: record it and go on.</summary>
    private void Safe(string step, Action action)
    {
        try { action(); }
        catch (Exception e)
        {
            Ui.Step("");
            Ui.Warn($"Étape « {step} » interrompue : {e.Message}");
            _report?.Errors.Add($"Étape « {step} » : {Crash.Describe(e)}");
        }
    }

    public static string ComputeVerdict(ScanReport report)
    {
        if (report.Detections.Count > 0) return "detected";
        if (report.Findings.Any(f => f.Severity == "high")) return "suspect";
        if (report.ProcessScans.Count == 0 && report.Sha1Scan is null) return "incomplete";
        if (report.ProcessScans.Any(s => s.Status != "ok")) return "incomplete";
        return "clean";
    }

    private void ScanSignatures(ScanReport report)
    {
        foreach (var target in config.Processes.Where(p => p.Kind is "service" or "process"))
        {
            foreach (var s in target.Strings.Where(s => s.Value.Length < MemoryScanner.MinStringLength))
                report.Errors.Add($"{target.Name} : string « {s.Value} » ignorée (moins de {MemoryScanner.MinStringLength} caractères)");

            var scanner = new MemoryScanner(target.Strings);
            if (!scanner.HasPatterns) continue;

            var pids = ResolvePids(target, out string? problem);
            if (problem is not null)
            {
                Ui.Step($"{target.Name}… ");
                Ui.Warn(problem);
                report.ProcessScans.Add(new ProcessScan { Name = target.Name, Kind = target.Kind, Status = problem });
                continue;
            }

            foreach (int pid in pids)
            {
                Ui.Step($"Mémoire de {target.Name} (PID {pid})… ");
                var (scan, detections) = scanner.Scan(pid, target.Name, target.Kind);
                report.ProcessScans.Add(scan);
                report.Detections.AddRange(detections);
                if (scan.Status == "ok") Ui.Ok($"{scan.BytesScanned / (1024 * 1024)} Mo en {scan.DurationMs} ms");
                else Ui.Warn(scan.Error ?? scan.Status);
            }
        }
    }

    /// <summary>
    /// explorer.exe keeps the names of recently opened files and folders in memory:
    /// a known cheat name there means the player browsed it, even if the file is gone.
    /// </summary>
    private void ScanKeywordsInExplorer(ScanReport report)
    {
        var keywords = rules.Keywords.High.Where(k => k.Length >= MemoryScanner.MinStringLength)
            .Select(k => new DetectionString { Value = k, Client = k }).ToList();
        if (keywords.Count == 0) return;

        var scanner = new MemoryScanner(keywords);
        var processes = Process.GetProcessesByName("explorer");
        try
        {
            foreach (var p in processes)
            {
                Ui.Step($"Noms de cheats connus dans explorer.exe (PID {p.Id})… ");
                var (scan, hits) = scanner.Scan(p.Id, "explorer.exe", "process");
                scan.Name = "explorer.exe (mots-clés)";
                report.ProcessScans.Add(scan);
                foreach (var hit in hits)
                {
                    // Keep only contexts where the name is a word of its own ("eulen_loader", not "vermeulen").
                    var contexts = (hit.Contexts ?? new List<string>()).Where(c => Heuristics.ContainsWord(c, hit.Value)).ToList();
                    if (contexts.Count == 0) continue;
                    report.Findings.Add(new Finding
                    {
                        Severity = "high",
                        Category = "Mémoire",
                        Title = $"« {hit.Value} » trouvé dans la mémoire d'explorer.exe",
                        Detail = "L'explorateur garde les noms des fichiers et dossiers ouverts récemment."
                                 + (contexts.Count > 0 ? " Contexte : " + string.Join(" | ", contexts) : ""),
                        Path = contexts.FirstOrDefault(c => c.Contains('\\')),
                    });
                }
                if (scan.Status == "ok") Ui.Ok();
                else Ui.Warn(scan.Error ?? scan.Status);
            }
        }
        finally
        {
            foreach (var p in processes) p.Dispose();
        }
    }

    private Dictionary<string, string> CollectArtefacts(ScanReport report)
    {
        Ui.Step("Historique d'exécution (BAM)… ");
        var devices = Forensics.DeviceMap();
        report.Bam = Forensics.ReadBam(devices, report.Errors);
        Ui.Ok($"{report.Bam.Count} entrées");

        Ui.Step("Prefetch… ");
        report.Prefetch = Prefetch.ReadAll(report.Errors);
        Ui.Ok($"{report.Prefetch.Count} programmes, {report.Prefetch.Sum(p => p.RunCount)} lancements");

        Ui.Step("Amcache (empreintes SHA-1 des programmes vus par Windows)… ");
        try
        {
            var amcache = Amcache.Read(report.Errors);
            foreach (var a in amcache)
                if (a.Path.Length > 3 && a.Path[1] == ':') a.Exists = File.Exists(a.Path);
            report.Amcache = amcache
                .Where(a => !a.Path.Contains(@"\windows\", StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(a => a.Recorded ?? DateTime.MinValue).ToList();
            Ui.Ok($"{amcache.Count} programmes");
        }
        catch (Exception e) { report.Errors.Add($"Amcache : {e.Message}"); Ui.Warn(e.Message); }

        report.RecycleBin = Forensics.ReadRecycleBin(report.Errors);

        Ui.Step("Recherche des exécutables… ");
        var candidates = FileHasher.CollectCandidates(report.Bam, report.Errors);
        Ui.Ok($"{candidates.Count} fichiers");
        return candidates;
    }

    private void HashCandidates(ScanReport report, Dictionary<string, string> candidates)
    {
        var wanted = new Dictionary<string, DetectionString>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in config.Processes.Where(p => p.Kind == "sha1").SelectMany(p => p.Strings))
            wanted.TryAdd(s.Value.Trim().ToLowerInvariant(), s);
        report.Detections.AddRange(MatchAmcache(report.Amcache, wanted));
        if (wanted.Count > 0)
        {
            var (summary, detections) = FileHasher.HashAndMatch(candidates, wanted,
                (done, total) => Ui.Progress("Calcul des SHA-1", done, total));
            report.Sha1Scan = summary;
            report.Detections.AddRange(detections);
        }
    }

    /// <summary>Signature SHA-1 found in Amcache: the cheat ran on this PC, even if the file is gone.</summary>
    public static List<Detection> MatchAmcache(List<AmcacheEntry> amcache, IReadOnlyDictionary<string, DetectionString> wanted)
    {
        var list = new List<Detection>();
        foreach (var a in amcache)
            if (a.Sha1 is not null && wanted.TryGetValue(a.Sha1, out var s))
                list.Add(new Detection
                {
                    Type = "sha1", StringId = s.Id, Value = s.Value, Client = s.Client, Path = a.Path,
                    Source = a.Exists == false ? "Amcache (fichier supprimé depuis)" : "Amcache",
                });
        return list;
    }

    /// <summary>Lists every program recorded in the memory of DPS and PcaSvc (see <see cref="TraceExtractor"/>).</summary>
    private static void ExtractExecutionTraces(ScanReport report)
    {
        var traces = new Dictionary<string, ExecutionTrace>();
        var devices = Forensics.DeviceMap();
        var done = new HashSet<uint>();
        foreach (var service in new[] { "DPS", "PcaSvc" })
        {
            var (found, running, pid) = Native.QueryService(service);
            if (!found || !running || pid == 0 || !done.Add(pid)) continue; // both can share one svchost
            Ui.Step($"Programmes lancés, d'après {service} (PID {pid})… ");
            var scan = TraceExtractor.Extract((int)pid, service, traces, devices);
            report.ProcessScans.Add(scan);
            if (scan.Status == "ok") Ui.Ok($"{scan.BytesScanned / (1024 * 1024)} Mo en {scan.DurationMs} ms");
            else Ui.Warn(scan.Error ?? scan.Status);
        }
        report.ExecutionTraces = TraceExtractor.Finalize(traces);
        int deleted = report.ExecutionTraces.Count(t => t.Exists == false);
        Ui.Line($"  ›  {report.ExecutionTraces.Count} programme(s) retrouvé(s), dont {deleted} supprimé(s)");
    }

    /// <summary>Executables created, renamed or deleted in the last 7 days, from the NTFS journal of each drive.</summary>
    private static void ReadFileJournal(ScanReport report)
    {
        var since = DateTime.UtcNow.AddDays(-7);
        string[] skipRoots =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        };
        var events = new List<FileEvent>();
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (!drive.IsReady || drive.DriveFormat != "NTFS" || drive.DriveType is not (DriveType.Fixed or DriveType.Removable)) continue;
            }
            catch (IOException) { continue; }
            string letter = drive.Name.TrimEnd('\\');
            Ui.Step($"Journal NTFS de {letter} (créations, renommages, suppressions)… ");
            var clock = Stopwatch.StartNew();
            var found = UsnJournal.Read(letter, since, report.Errors, out var created);
            if (created is { } c) report.JournalCreated[letter] = c;
            events.AddRange(found.Where(e => e.Folder is null
                || !skipRoots.Any(r => r.Length > 0 && e.Folder.StartsWith(r, StringComparison.OrdinalIgnoreCase))));
            Ui.Ok($"{found.Count} événement(s) en {clock.ElapsedMilliseconds} ms");
        }
        report.FileEvents = events.OrderByDescending(e => e.Time).Take(UsnJournal.MaxEvents).ToList();
    }

    /// <summary>USB history, kernel drivers, boot security, Defender, service start times.</summary>
    private void CollectSystemState(ScanReport report)
    {
        var devices = Forensics.DeviceMap();

        Ui.Step("Clés USB et périphériques (historique)… ");
        report.UsbDevices = SystemChecks.UsbStorage(report.Errors);
        Ui.Ok($"{report.UsbDevices.Count} périphérique(s) de stockage USB");

        Ui.Step("Autres Windows sur ce PC, disque de démarrage, entrées de démarrage… ");
        report.Os = OsInventory.Collect(report.Errors);
        Ui.Ok($"{report.Os.OtherWindows.Count} autre(s) Windows, disque système {report.Os.SystemBus ?? "?"}");

        Ui.Step("Pilotes kernel et configuration de démarrage… ");
        report.Security = SystemChecks.Security(report.Errors);
        foreach (var (name, started) in SystemChecks.TracingServiceStarts())
            report.Security.ServiceStarts[name] = started;

        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        var drivers = new Dictionary<string, DriverInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in SystemChecks.LoadedDrivers(devices, report.Errors))
            drivers[path] = new DriverInfo { Name = Path.GetFileName(path), Path = path, Loaded = true };
        foreach (var (service, path) in SystemChecks.DriverServices(devices))
            if (!drivers.ContainsKey(path)) drivers[path] = new DriverInfo { Name = Path.GetFileName(path), Path = path };
        foreach (var (time, service, path) in SystemChecks.RecentDriverInstalls(devices, report.Errors))
        {
            if (!drivers.TryGetValue(path, out var d)) drivers[path] = d = new DriverInfo { Name = Path.GetFileName(path), Path = path };
            d.Installed ??= time;
        }

        var vulnerable = rules.VulnerableDrivers.High.Concat(rules.VulnerableDrivers.Medium).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var d in drivers.Values)
        {
            bool inWindows = d.Path.StartsWith(windows, StringComparison.OrdinalIgnoreCase);
            if (inWindows && d.Installed is null && !vulnerable.Contains(d.Name)) continue; // stock Windows drivers
            d.Exists = File.Exists(d.Path);
            if (d.Exists == true && !inWindows) d.Signed = Authenticode.IsSigned(d.Path);
            report.Drivers.Add(d);
        }
        report.Drivers.Sort((a, b) => string.Compare(a.Path, b.Path, StringComparison.OrdinalIgnoreCase));
        Ui.Ok($"{drivers.Count(d => d.Value.Loaded)} pilote(s) chargé(s), {report.Drivers.Count} à examiner");
    }

    /// <summary>PIDs to scan, or a status explaining why there are none.</summary>
    private static List<int> ResolvePids(ProcessTarget target, out string? problem)
    {
        problem = null;
        if (target.Kind == "service")
        {
            var (found, running, pid) = Native.QueryService(target.Name);
            if (!found) { problem = "not_found"; return new(); }
            // A stopped DPS / PcaSvc service is itself suspicious: its memory traces are gone.
            if (!running || pid == 0) { problem = "service_stopped"; return new(); }
            return new List<int> { (int)pid };
        }

        string name = target.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? target.Name[..^4] : target.Name;
        var processes = Process.GetProcessesByName(name);
        var pids = processes.Select(p => p.Id).ToList();
        foreach (var p in processes) p.Dispose();
        if (pids.Count == 0) problem = "not_running";
        return pids;
    }
}
