using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Veritas.Scanner;

/// <summary>
/// Rule-based checks that need no signature: tampering with Windows tracing, cleared logs,
/// code injected into FiveM, disguised / unsigned / deleted programs, known cheat names.
/// Each finding is a lead for the staff, not proof on its own.
/// </summary>
internal sealed partial class Heuristics(ScanReport report, RuleSet rules)
{
    private const string UsbOrOtherDrive = "une clé USB ou un disque externe";

    private readonly string _windowsDir =
        Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
    private readonly string _systemDrive =
        Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";
    private readonly string[] _programFiles = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        }
        .Where(p => !string.IsNullOrEmpty(p)).Select(p => p.TrimEnd('\\') + "\\").ToArray();
    /// <summary>Veritas' own folder: never report the scanner itself.</summary>
    private readonly string _selfDir =
        (Path.GetDirectoryName(Environment.ProcessPath ?? "") ?? "").TrimEnd('\\') + "\\";

    private readonly Dictionary<string, Finding> _byPath = new(StringComparer.OrdinalIgnoreCase);

    [GeneratedRegex(@"\\Temp\\(\{[0-9A-Fa-f-]{36}\}[\\-]|[^\\]+\.tmp\\)")]
    private static partial Regex InstallerTempFolder();

    /// <summary>Folder Windows creates when an exe is run straight from inside an archive.</summary>
    [GeneratedRegex(@"\\Temp\\(?:[0-9A-Fa-f-]{36}_(?<archive>[^\\]+?\.(?:zip|rar|7z))\.[0-9A-Fa-f]{3}|(?<tool>Rar\$EX[A-Za-z0-9.]+|7zO[0-9A-F]+))\\", RegexOptions.IgnoreCase)]
    private static partial Regex ArchiveTempFolder();

    /// <summary>Developer tooling whose small unsigned launchers are normal.</summary>
    private static readonly string[] DeveloperFolders =
        {
            @"\.venv\", @"\venv\scripts\", @"\node_modules\", @"\.cargo\", @"\go\bin\", @"\anaconda3\", @"\miniconda3\",
            @"\bin\release\", @"\bin\debug\", @"\obj\release\", @"\obj\debug\", @"\__pycache__\",
        };

    /// <summary>Temporary files Windows tools create and delete on their own.</summary>
    private static readonly string[] SystemTempNames = { "__PSScriptPolicyTest_", "AslLog_", "~DF", "msedge_installer" };

    private static readonly string[] InstallerWords =
        { "setup", "install", "unins", "update", "redist", "dotnet-sdk", "vc_redist", "bootstrap", "microsoftedge_x64", "msedgeupdate" };

    public void Run(Dictionary<string, string> candidates)
    {
        Guard("services", ServiceTampering);
        Guard("journaux", ClearedEventLogs);
        Guard("prefetch", PrefetchState);
        Guard("traces DPS/PcaSvc", ExecutionTraces);
        Guard("journal NTFS", FileEvents);
        Guard("bam", BamExecutions);
        Guard("UserAssist", () => { foreach (var u in report.UserAssist) AnalyzeExecuted(u.Path, u.LastRun, "UserAssist", null); });
        Guard("prefetch", PrefetchNames);
        Guard("Amcache", AmcacheEntries);
        Guard("fivem", FiveMInjection);
        Guard("cheats actifs", () => report.Findings.AddRange(LiveCheats.Assess(LiveCheats.Scan(report.Errors), text => MatchKeyword(rules, text))));
        Guard("processus", RunningProcesses);
        Guard("fichiers", () => SuspiciousFiles(candidates));
        Guard("fichiers déguisés", HiddenExecutables);
        Guard("corbeille", RecycledExecutables);
        Guard("clés USB", UsbHistory);
        Guard("matériel DMA", DmaHardware);
        Guard("démarrage", BootSecurity);
        Guard("pilotes", KernelDrivers);
        Guard("redémarrages de services", ServiceRestarts);
        Guard("journal NTFS recréé", JournalRecreated);
        Guard("Defender", DefenderExclusions);
        Guard("autre Windows", () => report.Findings.AddRange(OsInventory.Assess(report.Os, report.StartedAt,
            report.System.InstallDate, report.Bam.Count + report.UserAssist.Count, report.System.VmIndicators.Count > 0)));
        Guard("démarrage", () => report.Findings.AddRange(BootChain.Assess(
            report.Os.FirmwareMode == "UEFI" ? report.Os.FirmwareEntries : null, report.Os.Bcd, report.Os.EfiFiles,
            report.StartedAt, text => MatchKeyword(rules, text))));
        Guard("démarrage avant Windows", () => report.Findings.AddRange(BootChain.AssessBoot(
            report.Os, report.Security.SecureBoot, report.UsbDevices, report.System.LastBoot, text => MatchKeyword(rules, text))));
        Guard("Amcache vidée", AmcacheWiped);
        Guard("Discord", () => report.Findings.AddRange(DiscordTraces.Assess(
            report.Discord.Where(d => PcCheckTool(d.Name) is null && !d.Name.StartsWith("veritas", StringComparison.OrdinalIgnoreCase)),
            text => MatchKeyword(rules, text))));
        Guard("contexte", Context);
        Guard("outils de PC check", CheckToolsSummary);
    }

    // ------------------------------------------------------------------ tampering

    private void ServiceTampering()
    {
        var services = new (string Name, string Severity, string Why)[]
        {
            ("DPS", "high", "Ce service garde les traces DPS des programmes lancés ; l'arrêter les efface."),
            ("PcaSvc", "high", "Ce service garde les traces PcaSvc des programmes lancés ; l'arrêter les efface."),
            ("EventLog", "high", "Le journal d'événements Windows n'enregistre plus rien."),
            ("bam", "high", "Le pilote BAM enregistre l'historique d'exécution des programmes."),
            ("SysMain", "medium", "SysMain alimente le Prefetch. Certains logiciels « d'optimisation » le coupent aussi."),
        };
        foreach (var (name, severity, why) in services)
        {
            var (found, running, _) = Native.QueryService(name);
            if (found && running) continue;
            // bam is a driver: when it wrote entries in the last hour it is plainly working.
            if (name == "bam" && report.Bam.Any(b => report.StartedAt - b.LastRun < TimeSpan.FromHours(1))) continue;
            Add(new Finding
            {
                Severity = severity,
                Category = "Altération",
                Title = found ? $"Service {name} arrêté" : $"Service {name} introuvable",
                Detail = why,
            });
        }
    }

    private void ClearedEventLogs()
    {
        // Security 1102 and System 104: "the log was cleared", over the last 30 days.
        foreach (var (log, id) in new[] { ("Security", 1102), ("System", 104) })
        {
            var query = new EventLogQuery(log, PathType.LogName,
                $"*[System[(EventID={id}) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]")
            { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            for (int i = 0; i < 5; i++)
            {
                using var record = reader.ReadEvent();
                if (record is null) break;
                Add(new Finding
                {
                    Severity = "high",
                    Category = "Altération",
                    Title = $"Journal {log} effacé",
                    Detail = "Effacer les journaux Windows supprime l'historique des actions récentes.",
                    Time = record.TimeCreated?.ToUniversalTime(),
                });
            }
        }
    }

    private void PrefetchState()
    {
        using var key = Registry.LocalMachine.OpenSubKey(
            @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters");
        if (key?.GetValue("EnablePrefetcher") is int value && value == 0)
        {
            Add(new Finding
            {
                Severity = "medium", Category = "Altération", Title = "Prefetch désactivé",
                Detail = "Windows n'enregistre plus les programmes lancés dans le Prefetch.",
            });
        }
        else if (report.Prefetch.Count < 15)
        {
            Add(new Finding
            {
                Severity = "medium", Category = "Altération", Title = "Prefetch presque vide",
                Detail = $"Seulement {report.Prefetch.Count} fichier(s) : le dossier a été vidé, ou SysMain est arrêté.",
            });
        }
    }

    // ------------------------------------------------------------------ executions

    /// <summary>Programs recorded by DPS / PcaSvc, deleted ones included.</summary>
    private void ExecutionTraces()
    {
        foreach (var t in report.ExecutionTraces)
        {
            string source = string.Join("+", t.Sources);
            if (t.Path is not null)
            {
                AnalyzeExecuted(t.Path, null, source, t.Compiled);
                continue;
            }
            // DPS entry without a path: only the file name is known.
            string title = "Programme suspect exécuté";
            if (KeywordIn(t.Name) is { } kw)
                AddPath("Exécution", title, t.Name, kw.Severity, $"nom proche de « {kw.Keyword} » ({source})", null, t.Compiled);
            if (CleanerIn(t.Name) is { } tool)
                AddPath("Exécution", title, t.Name, "medium", $"outil d'effacement de traces ({tool}, {source})", null, t.Compiled);
        }
    }

    private void BamExecutions()
    {
        foreach (var e in report.Bam) AnalyzeExecuted(e.Path, e.LastRun, "BAM", null);
    }

    private readonly List<(string Tool, string Path, DateTime? Time)> _checkTools = new();

    /// <summary>Another PC-check tool (Ocean, Detect, Echo…): not a cheat, but worth one line for the staff.</summary>
    private string? PcCheckTool(string path)
    {
        string name = WinName(path);
        return rules.PcCheckTools.FirstOrDefault(t => name.StartsWith(t, StringComparison.OrdinalIgnoreCase));
    }

    private void CheckToolsSummary()
    {
        if (_checkTools.Count == 0) return;
        var tools = _checkTools.Select(t => t.Tool.TrimEnd('-', '_', '.')).Distinct(StringComparer.OrdinalIgnoreCase);
        Add(new Finding
        {
            Severity = "info", Category = "Contexte", Title = "Déjà passé par d'autres outils de PC check",
            Detail = $"{string.Join(", ", tools)} : {_checkTools.Count} lancement(s). Normal pour un joueur déjà vérifié sur d'autres serveurs.",
            Time = _checkTools.Max(t => t.Time),
        });
    }

    /// <summary>Shared analysis for every program known to have run (BAM, DPS, PcaSvc).</summary>
    private void AnalyzeExecuted(string path, DateTime? time, string source, string? compiled)
    {
        const string title = "Programme suspect exécuté";
        // Bypass routes: a network share, or a device path no drive letter maps to any more (unplugged USB key, phone).
        if (path.StartsWith(@"\\") || path.StartsWith(@"\Device\Mup\", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(@"\Device\LanmanRedirector\", StringComparison.OrdinalIgnoreCase))
        {
            AddPath("Exécution", title, path, "medium", $"lancé depuis un partage réseau ({source})", time, compiled);
            return;
        }
        if (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            AddPath("Exécution", title, path, "high", $"lancé depuis un périphérique qui n'est plus branché (clé USB, téléphone, disque) ({source})", time, compiled);
            return;
        }
        if (!IsFilePath(path) || IsUnderWindows(path) || IsSelf(path)) return;
        if (PcCheckTool(path) is { } checker) { _checkTools.Add((checker, path, time)); return; }
        if (path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            // Windows records the shortcut; the program that really ran is its target.
            if (KeywordIn(path) is { } lkw) AddPath("Exécution", title, path, lkw.Severity, $"raccourci au nom proche de « {lkw.Keyword} » ({source})", time, compiled);
            if (ShellLink.Read(path) is { Target: { } target } link && IsFilePath(target) && !target.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            {
                string via = $"{source}, via le raccourci {WinName(path)}" + (link.Arguments is { } args ? $" avec les arguments « {args} »" : "");
                if (!WinName(path).StartsWith(Path.GetFileNameWithoutExtension(WinName(target)), StringComparison.OrdinalIgnoreCase)
                    && LocationOf(target) is not null && !Authenticode.IsSigned(target))
                    AddPath("Exécution", title, target, "high",
                        $"lancé par un raccourci au nom trompeur ({WinName(path)} → {WinName(target)}), programme non signé ({source})", time, compiled);
                AnalyzeExecuted(target, time, via, compiled);
            }
            return;
        }
        if (!IsProgramFile(path))
        {
            if (KeywordIn(path) is { } lkw) AddPath("Exécution", title, path, lkw.Severity, $"nom proche de « {lkw.Keyword} » ({source})", time, compiled);
            return;
        }

        // Run from inside an archive: Windows extracts it to Temp\<guid>_<archive>.xxx\ and deletes it after.
        if (ArchiveTempFolder().Match(path) is { Success: true } archive)
        {
            string archiveName = archive.Groups["archive"].Success ? archive.Groups["archive"].Value
                : archive.Groups["tool"].Value.StartsWith("Rar", StringComparison.OrdinalIgnoreCase) ? "WinRAR" : "7-Zip";
            string display = $"[archive {archiveName}]\\{Path.GetFileName(path)}";
            if (KeywordIn(path) is { } akw)
                AddPath("Exécution", title, display, akw.Severity, $"nom proche de « {akw.Keyword} » ({source})", time, compiled);
            if (Impersonated(path) is { } aapp)
                AddPath("Exécution", title, display, "high", $"porte le nom de {aapp} ({source})", time, compiled);
            if (!InstallerWords.Any(Path.GetFileName(path).ToLowerInvariant().Contains)) // an installer opened from its zip is normal
                AddPath("Exécution", title, display, "medium", $"lancé directement depuis l'archive {archiveName}, sans être extrait : voie de contournement connue ({source})", time, compiled);
            return;
        }

        bool storeApp = path.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase);
        bool exists = storeApp || File.Exists(path); // Store apps cannot be listed: assume present

        if (KeywordIn(path) is { } kw)
            AddPath("Exécution", title, path, kw.Severity, $"nom proche de « {kw.Keyword} » ({source})", time, compiled);
        if (CleanerIn(path) is { } tool)
            AddPath("Exécution", title, path, "medium", $"outil d'effacement de traces ({tool})", time, compiled);
        if (Impersonated(path) is { } app)
        {
            bool genuine = exists && Authenticode.IsSigned(path);
            AddPath("Exécution", title, path, genuine ? "medium" : "high",
                $"porte le nom de {app} mais n'est pas dans son dossier d'installation" + (exists ? "" : ", et a été supprimé"),
                time, compiled);
        }

        if (exists && !storeApp && ClaimedVendor(path) is { } claim)
            AddPath("Exécution", title, path, "high",
                $"se présente comme « {claim} » mais n'a pas la signature de cet éditeur : déguisement d'un cheat ou d'un loader ({source})", time, compiled);

        if (storeApp || IsTrustedInstall(path) || IsDeveloperTool(path)) return;
        string? where = SuspiciousLocation(path);
        if (!exists)
        {
            if (LooksLikeInstallerOrUpdate(path)) return;
            if (where == UsbOrOtherDrive && !Directory.Exists(Path.GetPathRoot(path)))
            {
                AddPath("Exécution", title, path, "high",
                    $"lancé depuis une clé USB ou un disque qui n'est plus branché ({source})", time, compiled);
                return;
            }
            string severity = where is null or "le dossier Temp" ? "low" : "medium";
            AddPath("Exécution", title, path, severity,
                where is null ? $"exécuté puis supprimé ({source})" : $"lancé depuis {where} puis supprimé ({source})",
                time, compiled);
        }
        else if (where is not null && !Authenticode.IsSigned(path))
        {
            AddPath("Exécution", title, path, "medium", $"non signé, lancé depuis {where} ({source})", time, compiled);
        }
    }

    /// <summary>Renames and deletions of executables from the NTFS journal.</summary>
    private void FileEvents()
    {
        var scanTime = report.StartedAt;
        foreach (var e in report.FileEvents)
        {
            string path = e.FullPath;
            if (SystemTempNames.Any(n => e.Name.StartsWith(n, StringComparison.OrdinalIgnoreCase))) continue;
            if (IsSelf(path) || (e.Folder is not null && (IsUnderWindows(path) || IsTrustedInstall(path) || IsDeveloperTool(path)))) continue;
            const string title = "Exécutable renommé ou supprimé";

            if (e.Action == "renamed" && e.OldName is { } oldName)
            {
                bool wasDownload = !UsnJournal.IsExecutable(oldName); // .crdownload / .tmp / .partial -> .exe
                if (KeywordIn(oldName) is { } okw)
                    AddPath("Journal NTFS", title, path, okw.Severity, $"s'appelait « {oldName} » (nom proche de « {okw.Keyword} »)", e.Time, null);
                if (KeywordIn(path) is { } nkw)
                    AddPath("Journal NTFS", title, path, nkw.Severity, $"renommé depuis « {oldName} » (nom proche de « {nkw.Keyword} »)", e.Time, null);
                if (!wasDownload && Impersonated(path) is { } app)
                    AddPath("Journal NTFS", title, path, "high", $"renommé de « {oldName} » en {app} pour se faire passer pour lui", e.Time, null);
                else if (!wasDownload && UsnJournal.IsExecutable(e.Name) && SuspiciousLocation(path) is { } where)
                    AddPath("Journal NTFS", title, path, "medium", $"exécutable renommé de « {oldName} » dans {where}", e.Time, null);
                continue;
            }

            if (e.Action == "deleted")
            {
                if (KeywordIn(path) is { } kw)
                    AddPath("Journal NTFS", title, path, kw.Severity, $"supprimé (nom proche de « {kw.Keyword} »)", e.Time, null);
                if (Impersonated(path) is { } app)
                    AddPath("Journal NTFS", title, path, "high", $"porte le nom de {app}, hors de son dossier, et a été supprimé", e.Time, null);
                if (scanTime - e.Time < TimeSpan.FromHours(2) && SuspiciousLocation(path) is { } where && !LooksLikeInstallerOrUpdate(path))
                    AddPath("Journal NTFS", title, path, "medium", $"supprimé {From(where)} moins de 2 h avant le scan", e.Time, null);
            }
        }
    }

    private void PrefetchNames()
    {
        const string title = "Programme suspect exécuté (Prefetch)";
        foreach (var p in report.Prefetch)
        {
            DateTime? last = p.LastRuns.Count > 0 ? p.LastRuns[0] : p.LastWrite;
            string runs = p.RunCount > 0 ? $"{p.RunCount} lancement(s)" : "lancé";
            string shown = p.Path ?? p.Name;
            string exe = p.Exe ?? (p.Name.LastIndexOf('-') is var dash and > 0 ? p.Name[..dash] : p.Name);

            if (p.FromMissingVolume && p.Path is not null && !LooksLikeInstallerOrUpdate(p.Path))
                AddPath("Exécution", title, shown, "high",
                    $"lancé depuis une clé USB ou un disque qui n'est plus sur ce PC ({runs}, Prefetch)", last, null);
            else if (p.Path is not null && !p.FromMissingVolume && last is { } t && report.StartedAt - t < TimeSpan.FromDays(30))
                AnalyzeExecuted(p.Path, last, $"Prefetch, {runs}", null);
            else
            {
                if (KeywordIn(exe) is { } kw)
                    AddPath("Exécution", title, shown, kw.Severity, $"nom proche de « {kw.Keyword} » ({runs})", last, null);
                if (CleanerIn(exe) is { } tool)
                    AddPath("Exécution", title, shown, "medium", $"outil d'effacement de traces ({tool})", last, null);
            }

            if (p.Path is not null && !IsUnderWindows(p.Path) && !IsTrustedInstall(p.Path) && !IsSelf(p.Path)
                && (p.FromMissingVolume || LocationOf(p.Path) is not null))
            {
                var dropped = p.Loaded.Where(f => f.Contains(@"\TEMP\", StringComparison.OrdinalIgnoreCase)
                                                   && f.EndsWith(".EXE", StringComparison.OrdinalIgnoreCase)).ToList();
                var keys = p.Loaded.Where(f => WinName(f).ToUpperInvariant() is "KEY.TXT" or "LICENSE.TXT" or "LICENCE.TXT" or "KEY.DAT" or "AUTH.TXT").ToList();
                if (dropped.Count > 0 && !LooksLikeInstallerOrUpdate(p.Path))
                    AddPath("Exécution", title, shown, "high",
                        $"se comporte comme un loader : il a écrit puis lancé {dropped.Count} programme(s) dans Temp ("
                        + string.Join(", ", dropped.Take(4).Select(WinName)) + ")"
                        + (keys.Count > 0 ? $" et lu un fichier de clé ({WinName(keys[0])})" : ""), last, null);
                else if (keys.Count > 0)
                    AddPath("Exécution", title, shown, "medium", $"lit un fichier de clé de licence ({WinName(keys[0])}), comme les loaders de cheats", last, null);
            }

            if (exe.StartsWith("FIVEM", StringComparison.OrdinalIgnoreCase))
                foreach (var file in p.Loaded)
                    if (FiveMLoadedSuspicious(file, p.FromMissingVolume) is { } why)
                        AddPath("FiveM", "Fichier chargé dans FiveM depuis un endroit anormal", file, why.Severity,
                            $"{why.Reason}. Windows l'a noté dans le Prefetch de {exe} : il a été chargé dans le jeu.", last, null);
        }
    }

    private void AmcacheEntries()
    {
        foreach (var a in report.Amcache)
        {
            if (a.Recorded is not { } t || report.StartedAt - t > TimeSpan.FromDays(14)) continue;
            AnalyzeExecuted(a.Path, t, "Amcache" + (a.Sha1 is null ? "" : $", SHA-1 {a.Sha1[..12]}…"), null);
        }
    }

    /// <summary>A Windows used for weeks keeps hundreds of programs in Amcache: a handful means it was wiped.</summary>
    private void AmcacheWiped()
    {
        if (report.Errors.Any(e => e.StartsWith("Amcache"))) return;
        bool oldEnough = report.System.InstallDate is { } d && report.StartedAt - d > TimeSpan.FromDays(3);
        int count = report.Amcache.Count;
        if (oldEnough && count < 25)
            Add(new Finding
            {
                Severity = count < 10 ? "high" : "medium", Category = "Altération", Title = $"Amcache presque vide ({count} programme(s))",
                Detail = "Windows y note chaque programme lancé ou installé ; sur un PC utilisé depuis plusieurs jours il y en a des centaines. "
                         + "Elle a été vidée (nettoyeur, Windows modifié) pour effacer l'historique.",
            });
    }

    /// <summary>A DLL/ASI that FiveM loaded from Downloads, Temp, the Desktop, an unplugged drive or with a cheat name.</summary>
    internal (string Severity, string Reason)? FiveMLoadedSuspicious(string file, bool _)
    {
        string f = file.ToUpperInvariant();
        bool code = f.EndsWith(".DLL") || f.EndsWith(".ASI") || f.EndsWith(".EXE");
        if (!code) return null;
        if (KeywordIn(file) is { } kw) return (kw.Severity, $"nom proche de « {kw.Keyword} »");
        if (f.Contains(@"\FIVEM") || f.Contains("GRAND THEFT AUTO") || f.Contains(@"\GTAV") || f.Contains(@"\STEAMAPPS")
            || f.Contains("EPIC GAMES") || f.Contains("ROCKSTAR GAMES")) return null;
        if (f.StartsWith(@"\VOLUME{")) return ("high", "chargé depuis une clé USB ou un disque qui n'est plus branché");
        return LocationOf(file) switch
        {
            "le dossier Temp" or "Téléchargements" or "le Bureau" or "Documents" => ("high", $"chargé depuis {LocationOf(file)}"),
            _ => null,
        };
    }

    // ------------------------------------------------------------------ FiveM, processes, files

    private void FiveMInjection()
    {
        var processes = Process.GetProcesses()
            .Where(p => p.ProcessName.StartsWith("FiveM", StringComparison.OrdinalIgnoreCase)).ToList();
        if (processes.Count == 0)
        {
            Add(new Finding
            {
                Severity = "info", Category = "FiveM", Title = "FiveM n'était pas lancé",
                Detail = "La recherche de DLL injectées n'a pas pu être faite. Fais lancer FiveM avant le scan.",
            });
            return;
        }

        foreach (var process in processes)
        {
            using (process)
            {
                string? exe = Native.ProcessImagePath(process.Id);
                var trustedRoots = new List<string>();
                if (exe is not null) trustedRoots.Add(FiveMRoot(exe));

                List<string> modules;
                try
                {
                    modules = process.Modules.Cast<ProcessModule>().Select(m => m.FileName ?? "").Where(f => f.Length > 0).ToList();
                }
                catch (Exception e)
                {
                    Add(new Finding
                    {
                        Severity = "low", Category = "FiveM", Title = $"Modules de {process.ProcessName} illisibles",
                        Detail = e.Message,
                    });
                    continue;
                }

                // The game's own folder (GTA V) can live on any drive.
                foreach (var m in modules)
                {
                    string name = Path.GetFileName(m);
                    if (name.StartsWith("GTA5", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                        trustedRoots.Add(Path.GetDirectoryName(m)!.TrimEnd('\\') + "\\");
                }

                foreach (var module in modules)
                {
                    if (IsUnderWindows(module)) continue;
                    bool trusted = IsTrustedInstall(module) || IsGameFolder(module)
                        || trustedRoots.Any(r => module.StartsWith(r, StringComparison.OrdinalIgnoreCase));
                    string title = $"Module suspect chargé dans {process.ProcessName}";

                    if (KeywordIn(module) is { } kw)
                        AddPath("FiveM", title, module, "high", $"nom proche de « {kw.Keyword} »", null, null);
                    if (!trusted && !Authenticode.IsSigned(module))
                        AddPath("FiveM", title, module, "high", "DLL non signée, hors des dossiers de FiveM et du jeu", null, null);
                    else if (!trusted && SuspiciousLocation(module) is { } where)
                        AddPath("FiveM", title, module, "medium", $"chargée depuis {where}", null, null);
                }
            }
        }
    }

    /// <summary>GTA V installs (Steam, Epic, Rockstar, Legacy/Enhanced): FiveM loads the game's own DLLs from there.</summary>
    private static bool IsGameFolder(string path)
    {
        string p = path.ToUpperInvariant();
        return p.Contains("GRAND THEFT AUTO") || p.Contains(@"\GTAV") || p.Contains(@"\GTA V\");
    }

    private void RunningProcesses()
    {
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                if (process.Id <= 4) continue;
                string? path = Native.ProcessImagePath(process.Id);
                if (path is null || IsUnderWindows(path) || IsSelf(path)) continue;
                const string title = "Processus suspect en cours";

                if (KeywordIn(path) is { } kw)
                    AddPath("Processus", title, path, kw.Severity, $"nom proche de « {kw.Keyword} »", null, null);
                if (CleanerIn(path) is { } tool)
                    AddPath("Processus", title, path, "medium", $"outil d'effacement de traces ({tool})", null, null);
                if (Impersonated(path) is { } app)
                    AddPath("Processus", title, path, Authenticode.IsSigned(path) ? "medium" : "high",
                        $"porte le nom de {app} mais n'est pas dans son dossier d'installation", null, null);
                if (SuspiciousLocation(path) is { } where && !Authenticode.IsSigned(path))
                    AddPath("Processus", title, path, "medium", $"non signé, lancé depuis {where}", null, null);
            }
        }
    }

    private void SuspiciousFiles(Dictionary<string, string> candidates)
    {
        foreach (var (path, source) in candidates)
        {
            if ((source != "User folders" && source != "Disque") || IsSelf(path) || IsDeveloperTool(path)) continue;
            var kw = KeywordIn(path);
            string? app = Impersonated(path);
            if (kw is null && app is null) continue;

            DateTime? modified = null;
            try { modified = File.GetLastWriteTimeUtc(path); } catch { /* vanished */ }
            const string title = "Fichier suspect sur le disque";
            // A generic word ("executor", "bypass") in a file that never ran is too weak: only known cheat names count.
            if (kw is { } k && k.Severity == "high")
                AddPath("Fichier", title, path, "high", $"nom proche de « {k.Keyword} »", modified, null);
            if (app is not null && !Authenticode.IsSigned(path))
                AddPath("Fichier", title, path, "medium", $"non signé et porte le nom de {app}", modified, null);
        }
    }

    private void HiddenExecutables()
    {
        foreach (var path in report.HiddenExecutables)
        {
            if (IsSelf(path) || IsDeveloperTool(path)) continue;
            if (KeywordIn(path) is null && Authenticode.IsSigned(path)) continue; // e.g. EA anti-cheat ships signed PE files as .cfg
            string? where = SuspiciousLocation(path);
            AddPath("Fichier", "Exécutable caché sous une fausse extension", path, where is null ? "medium" : "high",
                $"le fichier porte l'extension {Path.GetExtension(path)} mais c'est un programme Windows (en-tête MZ/PE)"
                + (where is null ? "" : $", dans {where}"), SafeModified(path), null);
        }
    }

    private void RecycledExecutables()
    {
        foreach (var r in report.RecycledExecutables)
        {
            string original = r.OriginalPath;
            string title = "Exécutable dans la corbeille";
            string when = r.Deleted is { } d ? $" le {d.ToLocalTime():dd/MM/yyyy HH:mm}" : "";
            if (KeywordIn(original) is { } kw)
                AddPath("Corbeille", title, original, kw.Severity, $"supprimé{when} (nom proche de « {kw.Keyword} »)", r.Deleted, null);
            if (Impersonated(original) is { } app)
                AddPath("Corbeille", title, original, "high", $"porte le nom de {app} hors de son dossier, supprimé{when}", r.Deleted, null);
            AddPath("Corbeille", title, original, "low", $"supprimé{when}, toujours récupérable : {Path.GetFileName(r.StoredPath)}", r.Deleted, null);
        }
    }

    private static DateTime? SafeModified(string path)
    {
        try { return File.GetLastWriteTimeUtc(path); } catch { return null; }
    }

    // ------------------------------------------------------------------ hardware, kernel, bypasses

    private void UsbHistory()
    {
        var scan = report.StartedAt;
        foreach (var usb in report.UsbDevices)
        {
            string name = string.IsNullOrEmpty(usb.Name) ? usb.InstanceId : usb.Name;
            string id = $"USB:{usb.InstanceId}";
            if (usb.LastRemoval is { } removed && removed <= scan && scan - removed < TimeSpan.FromHours(2))
                AddPath("Clé USB", "Clé USB retirée juste avant le scan", id, "medium",
                    $"{name} retirée {Ago(scan - removed)} avant le scan : vérifie ce qui a été lancé depuis cette clé", removed, null);
            else if (usb.LastArrival is { } plugged && scan - plugged < TimeSpan.FromHours(24))
                AddPath("Clé USB", usb.Present ? "Clé USB branchée" : "Clé USB branchée récemment", id, "low",
                    $"{name}, branchée {Ago(scan - plugged)} avant le scan" + (usb.Present ? " (toujours branchée)" : ""), plugged, null);
        }
    }

    private void DmaHardware()
    {
        if (rules.DmaDevices.Count == 0) return;
        foreach (var enumerator in new[] { "PCI", "USB" })
        {
            foreach (var device in SystemChecks.Devices(enumerator, report.Errors))
            {
                var rule = rules.DmaDevices.FirstOrDefault(r => device.InstanceId.StartsWith(r.Id, StringComparison.OrdinalIgnoreCase));
                if (rule is null) continue;
                AddPath("Matériel", device.Present ? "Carte DMA possible branchée" : "Carte DMA possible déjà branchée",
                    device.InstanceId, device.Present ? "high" : "medium",
                    $"{rule.Label}. Nom affiché : {(string.IsNullOrEmpty(device.Name) ? "?" : device.Name)}"
                    + (device.LastArrival is { } t ? $", dernière connexion {t.ToLocalTime():dd/MM/yyyy HH:mm}" : ""),
                    device.LastArrival, null);
            }
        }
    }

    private void BootSecurity()
    {
        var s = report.Security;
        if (s.TestSigning)
            Add(new Finding { Severity = "high", Category = "Kernel", Title = "Mode « test signing » activé",
                Detail = "Windows accepte des pilotes non signés : c'est ce qu'utilisent les cheats kernel." });
        if (s.IntegrityChecksDisabled)
            Add(new Finding { Severity = "high", Category = "Kernel", Title = "Contrôle d'intégrité des pilotes désactivé",
                Detail = $"Options de démarrage : {s.BootOptions}" });
        if (s.KernelDebug)
            Add(new Finding { Severity = "medium", Category = "Kernel", Title = "Débogage du noyau activé",
                Detail = $"Options de démarrage : {s.BootOptions}" });
        if (s.SecureBoot == false)
            Add(new Finding { Severity = "medium", Category = "Kernel", Title = "Secure Boot désactivé",
                Detail = "Nécessaire pour charger un cheat EFI / bootkit avant Windows. Souvent désactivé aussi pour d'autres raisons (dual boot, vieux PC)." });
        if (s.VulnerableDriverBlocklist == false)
            Add(new Finding { Severity = "medium", Category = "Kernel", Title = "Liste de blocage des pilotes vulnérables désactivée",
                Detail = "Windows laisse charger les pilotes vulnérables connus, utilisés pour injecter du code dans le noyau." });
        if (s.MemoryIntegrity == false)
            Add(new Finding { Severity = "info", Category = "Kernel", Title = "Intégrité de la mémoire (HVCI) désactivée",
                Detail = "Réglage par défaut sur beaucoup de PC, mais l'activer bloque la plupart des cheats kernel." });
        if (s.HypervisorLaunch == "Off")
            Add(new Finding { Severity = "medium", Category = "Kernel", Title = "Hyperviseur désactivé au démarrage",
                Detail = "hypervisorlaunchtype = off : c'est la dernière protection que les loaders de cheats (kdmapper) demandent de couper pour charger un pilote vulnérable." });

        // The exact recipe a kernel-cheat mapper (kdmapper) needs: these protections off together.
        var disabled = new List<string>();
        if (s.MemoryIntegrity == false) disabled.Add("intégrité mémoire (HVCI)");
        if (s.VulnerableDriverBlocklist == false) disabled.Add("blocage des pilotes vulnérables");
        if (s.HypervisorLaunch == "Off" || s.Vbs == false) disabled.Add("hyperviseur / VBS");
        if (s.TestSigning) disabled.Add("signature des pilotes (test signing)");
        if (disabled.Count >= 2)
            Add(new Finding { Severity = "high", Category = "Kernel", Title = "PC préparé pour charger un cheat kernel",
                Detail = "Plusieurs protections du noyau sont coupées en même temps : " + string.Join(", ", disabled)
                       + ". C'est exactement l'état qu'un loader comme kdmapper exige pour injecter un pilote vulnérable (cheat « external » / kernel). Un PC de jeu normal les laisse activées." });
    }

    private void KernelDrivers()
    {
        var high = rules.VulnerableDrivers.High.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var medium = rules.VulnerableDrivers.Medium.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var d in report.Drivers)
        {
            // Anti-cheat drivers (Vanguard, EAC, BattlEye, Ricochet…) live in game folders: never a finding by location.
            if (rules.AnticheatDrivers.Any(a => WinName(d.Path).Contains(a, StringComparison.OrdinalIgnoreCase)) && d.Signed != false) continue;
            string title = d.Loaded ? "Pilote kernel suspect chargé" : "Pilote kernel suspect installé";
            string state = d.Loaded ? "chargé en mémoire" : "enregistré comme service";
            if (high.Contains(d.Name) && ShippedWithTool(d.Path) is { } tool)
                AddPath("Kernel", title, d.Path, "medium",
                    $"pilote vulnérable connu, installé avec {tool} (logiciel légitime) mais aussi détourné pour charger des cheats kernel ({state}) : vérifie que {tool} est vraiment utilisé", d.Installed, null);
            else if (high.Contains(d.Name))
                AddPath("Kernel", title, d.Path, "high", $"pilote vulnérable connu, utilisé pour charger des cheats kernel ({state})", d.Installed, null);
            else if (medium.Contains(d.Name))
                AddPath("Kernel", title, d.Path, "medium", $"pilote vulnérable connu, aussi utilisé par des outils légitimes ({state})", d.Installed, null);
            if (KeywordIn(d.Path) is { } kw)
                AddPath("Kernel", title, d.Path, "high", $"nom proche de « {kw.Keyword} » ({state})", d.Installed, null);
            if (IsUnderWindows(d.Path)) continue;
            if (SuspiciousLocation(d.Path) is { } where)
                AddPath("Kernel", title, d.Path, "high", $"pilote placé dans {where} ({state})", d.Installed, null);
            else if (d.Exists == true && d.Signed == false && !IsTrustedInstall(d.Path))
                AddPath("Kernel", title, d.Path, d.Loaded ? "high" : "medium", $"pilote sans signature valide ({state})", d.Installed, null);
            else if (d.Exists == false && d.Loaded)
                AddPath("Kernel", title, d.Path, "high", "pilote chargé dont le fichier a été supprimé", d.Installed, null);
        }
    }

    /// <summary>Signed tools that ship a vulnerable driver next to their exe (MSI Afterburner → RTCore64.sys…).</summary>
    private static string? ShippedWithTool(string driverPath)
    {
        try
        {
            string? dir = Path.GetDirectoryName(driverPath);
            if (dir is null) return null;
            foreach (var (exe, tool) in new[] { ("MSIAfterburner.exe", "MSI Afterburner"), ("HWiNFO64.exe", "HWiNFO"), ("cpuz.exe", "CPU-Z"), ("GPU-Z.exe", "GPU-Z") })
            {
                string candidate = Path.Combine(dir, exe);
                if (File.Exists(candidate) && Authenticode.IsSigned(candidate)) return tool;
            }
        }
        catch { }
        return null;
    }

    private void ServiceRestarts()
    {
        if (report.System.LastBoot is not { } boot) return;
        foreach (var (name, started) in report.Security.ServiceStarts)
        {
            var delay = started - boot;
            if (delay < TimeSpan.FromMinutes(10)) continue;
            string severity = name switch { "DPS" or "EventLog" => "high", "PcaSvc" => "medium", _ => "low" };
            string why = name == "explorer.exe"
                ? "L'explorateur a été relancé : les noms de fichiers ouverts avant ont disparu de sa mémoire (peut aussi être un plantage ou une connexion tardive)."
                : "Redémarrer ce service efface toutes les traces qu'il gardait en mémoire.";
            Add(new Finding
            {
                Severity = severity, Category = "Altération", Title = $"{name} redémarré {Ago(delay)} après le démarrage du PC",
                Detail = why, Time = started,
            });
        }
    }

    private void JournalRecreated()
    {
        var installed = report.System.InstallDate;
        foreach (var (drive, created) in report.JournalCreated)
        {
            if (report.StartedAt - created > TimeSpan.FromDays(30)) continue;
            if (installed is { } i && created - i < TimeSpan.FromDays(1)) continue; // fresh Windows install
            Add(new Finding
            {
                Severity = "high", Category = "Altération", Title = $"Journal NTFS de {drive} recréé le {created.ToLocalTime():dd/MM/yyyy HH:mm}",
                Detail = "Le journal des fichiers a été supprimé puis recréé (fsutil usn deletejournal) : l'historique d'avant est perdu.",
                Time = created,
            });
        }
    }

    private void DefenderExclusions()
    {
        var s = report.Security;
        if (s.DefenderRealtime == false)
            Add(new Finding { Severity = "low", Category = "Defender", Title = "Protection en temps réel de Defender désactivée",
                Detail = "Les cheats demandent souvent de couper l'antivirus." });
        foreach (var exclusion in s.DefenderExclusions)
        {
            string text = exclusion.TrimEnd('\\');
            bool wholeDrive = text.Length <= 2 && text.EndsWith(':');
            string? where = SuspiciousLocation(text + "\\");
            var kw = KeywordIn(text);
            if (!wholeDrive && where is null && kw is null) continue;
            string severity = wholeDrive || kw?.Severity == "high" ? "high" : "medium";
            string reason = wholeDrive ? "tout un disque est exclu de l'analyse antivirus"
                : kw is { } k ? $"nom proche de « {k.Keyword} »" : $"dossier exclu dans {where}";
            AddPath("Defender", "Exclusion Windows Defender suspecte", exclusion, severity, reason, null, null);
        }
    }

    /// <summary>"Téléchargements" -> "de Téléchargements", "le dossier Temp" -> "du dossier Temp".</summary>
    private static string From(string where) => where switch
    {
        "le dossier Temp" => "du dossier Temp",
        "le Bureau" => "du Bureau",
        UsbOrOtherDrive => "d'une clé USB ou d'un disque externe",
        _ => "de " + where,
    };

    private static string Ago(TimeSpan t) =>
        t.TotalMinutes < 60 ? $"{Math.Max(1, (int)t.TotalMinutes)} min"
        : t.TotalHours < 48 ? $"{(int)t.TotalHours} h"
        : $"{(int)t.TotalDays} j";

    /// <summary>
    /// The "bypass with my OS" setup: a Windows built with Dism++/NTLite where the services that keep traces
    /// (DPS, PcaSvc) were removed, freshly installed just for the check.
    /// </summary>
    private void PreparedWindows(DateTime now)
    {
        var removed = report.Findings.Where(f => f.Title is "Service DPS introuvable" or "Service PcaSvc introuvable" or "Service bam introuvable")
            .Select(f => f.Title.Split(' ')[1]).ToList();
        var paths = report.Bam.Select(b => b.Path)
            .Concat(report.UserAssist.Select(u => u.Path))
            .Concat(report.Prefetch.Select(p => p.Path ?? p.Exe ?? p.Name))
            .Concat(report.Amcache.Select(a => a.Path));
        string? builder = null, builderPath = null;
        foreach (var p in paths)
        {
            var tool = rules.OsBuilderTools.FirstOrDefault(t => p.Contains(t, StringComparison.OrdinalIgnoreCase));
            if (tool is null) continue;
            builder = tool; builderPath = p; break;
        }
        bool fresh = report.System.InstallDate is { } installed && now - installed < TimeSpan.FromDays(7);

        if (removed.Count > 0 && (fresh || builder is not null))
            Add(new Finding
            {
                Severity = "high", Category = "Bypass", Title = "Windows préparé pour passer les checks",
                Detail = $"Service(s) {string.Join(", ", removed)} supprimé(s) de Windows"
                         + (fresh ? ", Windows installé il y a moins de 7 jours" : "")
                         + (builder is null ? "" : $", outil de modification de Windows lancé ({builder})")
                         + ". C'est le profil d'un « OS de bypass » : un Windows allégé sans les services qui gardent les traces, installé pour le check. Demande un check sur son Windows habituel.",
                Path = builderPath,
            });
        else if (builder is not null)
            Add(new Finding
            {
                Severity = "medium", Category = "Bypass", Title = "Outil de modification de Windows utilisé",
                Detail = $"{builder} sert à créer des Windows allégés (services et journaux retirés).", Path = builderPath,
            });
    }

    private void Context()
    {
        var now = DateTime.UtcNow;
        var sys = report.System;
        if (sys.InstallDate is { } installed && now - installed < TimeSpan.FromDays(7))
            Add(new Finding
            {
                Severity = "medium", Category = "Contexte", Title = $"Windows installé il y a {(now - installed).Days} jour(s)",
                Detail = "Une réinstallation récente efface tout l'historique.", Time = installed,
            });
        PreparedWindows(now);
        if (sys.LastBoot is { } boot && now - boot < TimeSpan.FromMinutes(30))
            Add(new Finding
            {
                Severity = "medium", Category = "Contexte", Title = $"PC redémarré il y a {(int)(now - boot).TotalMinutes} min",
                Detail = "Un redémarrage remet à zéro les traces en mémoire (DPS, PcaSvc, explorer).", Time = boot,
            });
        if (report.RecycleBin.LastModified is { } bin && now - bin < TimeSpan.FromHours(3))
            Add(new Finding
            {
                Severity = "low", Category = "Contexte", Title = "Corbeille modifiée juste avant le scan",
                Detail = "Des fichiers ont été supprimés ou la corbeille vidée dans les 3 dernières heures.", Time = bin,
            });
        if (sys.VmIndicators.Count > 0)
            Add(new Finding
            {
                Severity = "medium", Category = "Contexte", Title = "Machine virtuelle détectée",
                Detail = string.Join(", ", sys.VmIndicators) + ". Le check ne porte peut-être pas sur le vrai PC du joueur.",
            });
    }

    // ------------------------------------------------------------------ helpers

    private void Guard(string name, Action check)
    {
        try { check(); }
        catch (Exception e) { report.Errors.Add($"Analyse {name} : {e.Message}"); }
    }

    private void Add(Finding finding) => report.Findings.Add(finding);

    /// <summary>One finding per path: reasons are merged and the highest severity wins.</summary>
    private void AddPath(string category, string title, string path, string severity, string reason, DateTime? time, string? compiled)
    {
        string key = $"{category}|{path}";
        if (!_byPath.TryGetValue(key, out var finding))
        {
            finding = new Finding { Severity = severity, Category = category, Title = title, Path = path, Detail = reason, Time = time };
            _byPath[key] = finding;
            report.Findings.Add(finding);
        }
        else
        {
            if (!(finding.Detail ?? "").Contains(reason)) finding.Detail = $"{finding.Detail} · {reason}";
            if (Finding.Rank(severity) > Finding.Rank(finding.Severity)) finding.Severity = severity;
            finding.Time ??= time;
        }
        // The DPS compile date is a ready-made signature for the String Builder / rules.json.
        if (compiled is not null && !(finding.Detail ?? "").Contains(compiled))
            finding.Detail = $"{finding.Detail} · compilé le {compiled} (DPS)";
    }

    /// <summary>Matches the file name and its folder name against the keyword lists (whole words only).</summary>
    private (string Severity, string Keyword)? KeywordIn(string path)
    {
        string name = Path.GetFileName(path);
        string folder = Path.GetFileName(Path.GetDirectoryName(path) ?? "") ?? "";
        return MatchKeyword(rules, $"{folder}\\{name}");
    }

    /// <summary>Known cheat names (high) first, then generic cheat vocabulary (medium), as whole words.</summary>
    public static (string Severity, string Keyword)? MatchKeyword(RuleSet rules, string text)
    {
        foreach (var k in rules.Keywords.High)
            if (k.Length >= 4 && ContainsWord(text, k)) return ("high", k);
        foreach (var k in rules.Keywords.Medium)
            if (k.Length >= 4 && ContainsWord(text, k)) return ("medium", k);
        return null;
    }

    /// <summary>
    /// True when <paramref name="keyword"/> appears as a word: no letter just before it, and no
    /// lowercase letter just after it. "Eulen_loader", "EulenCheats", "eulen.exe" match;
    /// "vermeulen" or "eulenschmiede" do not.
    /// </summary>
    public static bool ContainsWord(string text, string keyword)
    {
        for (int i = text.IndexOf(keyword, StringComparison.OrdinalIgnoreCase); i >= 0;
             i = text.IndexOf(keyword, i + 1, StringComparison.OrdinalIgnoreCase))
        {
            int end = i + keyword.Length;
            bool left = i == 0 || !char.IsLetter(text[i - 1]);
            bool right = end >= text.Length || !char.IsLower(text[end]);
            if (left && right) return true;
        }
        return false;
    }

    private string? CleanerIn(string path)
    {
        string name = Path.GetFileName(path);
        return rules.TraceCleaners.FirstOrDefault(c => c.Length >= 4 && name.Contains(c, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Name of the legitimate app this file pretends to be, if it lives outside that app's folders.</summary>
    private string? Impersonated(string path)
    {
        string name = Path.GetFileName(path).ToLowerInvariant();
        var entry = rules.KnownApps.FirstOrDefault(kv => kv.Key.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (entry.Value is null) return null;
        string lower = path.ToLowerInvariant();
        return entry.Value.Any(fragment => lower.Contains(fragment.ToLowerInvariant())) ? null : Path.GetFileName(path);
    }

    private bool LooksLikeInstallerOrUpdate(string path)
    {
        string lower = path.ToLowerInvariant();
        string name = Path.GetFileName(lower);
        if (InstallerWords.Any(name.Contains) || InstallerTempFolder().IsMatch(path)) return true;
        if (SystemTempNames.Any(n => Path.GetFileName(path).StartsWith(n, StringComparison.OrdinalIgnoreCase))) return true;
        // Apps that update themselves in AppData (Discord, Teams…) delete their old versions.
        return (lower.Contains(@"\appdata\local\") || lower.Contains(@"\appdata\roaming\")) && !lower.Contains(@"\temp\");
    }

    private static bool IsDeveloperTool(string path) =>
        DeveloperFolders.Any(f => path.Contains(f, StringComparison.OrdinalIgnoreCase));

    private static bool IsFilePath(string path) => path.Length > 3 && path[1] == ':' && path[2] == '\\';

    private bool IsSelf(string path) =>
        (_selfDir.Length > 1 && path.StartsWith(_selfDir, StringComparison.OrdinalIgnoreCase)) || IsVeritasCopy(path);

    private static readonly Lazy<(long Size, string? Sha)> SelfFile = new(() =>
    {
        try
        {
            string? exe = Environment.ProcessPath;
            if (exe is null) return (-1, null);
            using var f = File.OpenRead(exe);
            return (f.Length, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(f)));
        }
        catch { return (-1, null); }
    });

    /// <summary>
    /// An earlier copy of Veritas itself (extracted from a zip into Temp, renamed…): its name starts with
    /// "veritas" and it is either gone or byte-identical to this exe. A cheat merely renamed "veritas" stays flagged.
    /// </summary>
    private static bool IsVeritasCopy(string path)
    {
        string name = WinName(path);
        if (!name.StartsWith("veritas", StringComparison.OrdinalIgnoreCase)) return false;
        try
        {
            if (!File.Exists(path)) return true;
            var self = SelfFile.Value;
            if (self.Sha is null || new FileInfo(path).Length != self.Size) return false;
            using var f = File.OpenRead(path);
            return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(f)) == self.Sha;
        }
        catch { return false; }
    }

    /// <summary>
    /// The program's version info claims a well-known publisher (Microsoft, NVIDIA, WiseCleaner…) but the file is not signed:
    /// real software from these publishers always is. Returns the claimed product, or null.
    /// </summary>
    private string? ClaimedVendor(string path)
    {
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) return null;
        try
        {
            var v = FileVersionInfo.GetVersionInfo(path);
            if (MatchVendor(v.CompanyName, v.ProductName, v.FileDescription, rules.TrustedVendors) is not { } claim) return null;
            return Authenticode.IsSigned(path) ? null : claim;
        }
        catch { return null; }
    }

    /// <summary>Pure part of <see cref="ClaimedVendor"/>: which trusted publisher the version strings name.</summary>
    public static string? MatchVendor(string? company, string? product, string? description, IEnumerable<string> vendors)
    {
        string text = $"{company} | {product} | {description}";
        var vendor = vendors.FirstOrDefault(v => v.Length >= 3 && text.Contains(v, StringComparison.OrdinalIgnoreCase));
        if (vendor is null) return null;
        string shown = string.Join(" · ", new[] { product, company }.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct());
        return shown.Length > 0 ? shown : vendor;
    }

    /// <summary>File name of a Windows path, whatever OS the code runs on (tests run on Linux).</summary>
    private static string WinName(string path) => path[(path.LastIndexOfAny(new[] { '\\', '/' }) + 1)..];

    /// <summary>Executables worth judging; shortcuts (.lnk) and app ids only matter for their name.</summary>
    private static bool IsProgramFile(string path) =>
        Path.GetExtension(path).ToLowerInvariant() is ".exe" or ".com" or ".scr" or ".bat" or ".cmd" or ".ps1" or ".dll" or ".pif" or ".vbs" or ".js";

    private bool IsUnderWindows(string path) =>
        path.StartsWith(_windowsDir, StringComparison.OrdinalIgnoreCase)
        && !path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase);

    private bool IsTrustedInstall(string path) =>
        _programFiles.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    private string? SuspiciousLocation(string path) => LocationOf(path);

    /// <summary>Places cheats are usually run from, or null for a normal location.</summary>
    public static string? LocationOf(string path)
    {
        string systemDrive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";
        string p = path.ToLowerInvariant();
        if (IsFilePath(path) && !p.StartsWith(systemDrive.ToLowerInvariant()))
            return Drives.IsExternal(path[0]) ? UsbOrOtherDrive : null; // a second internal disk (games) is normal
        if (p.Contains(@"\appdata\local\temp\") || p.Contains(@"\windows\temp\")) return "le dossier Temp";
        if (p.Contains(@"\downloads\")) return "Téléchargements";
        if (p.Contains(@"\desktop\")) return "le Bureau";
        if (p.Contains(@"\documents\")) return "Documents";
        return null;
    }

    /// <summary>FiveM installs in ...\FiveM\FiveM.app\: trust everything under ...\FiveM\.</summary>
    private static string FiveMRoot(string exe)
    {
        int i = exe.IndexOf(@"\FiveM.app\", StringComparison.OrdinalIgnoreCase);
        return i >= 0 ? exe[..(i + 1)] : (Path.GetDirectoryName(exe) ?? exe).TrimEnd('\\') + "\\";
    }
}
