using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Veritas.Scanner;

/// <summary>
/// Traces of how FiveM cheats are loaded and hidden today:
///  - loaders shipped as applications (recent installs / uninstalls, KeyAuth licensing, cheat domains in the DNS cache);
///  - DLL proxying in the FiveM / GTA folders (winmm.dll, version.dll…), unsigned FiveM plugins, .asi files;
///  - user COM classes started through rundll32 (a documented FiveM bypass);
///  - anti-forensic commands typed in PowerShell or Win+R; programs launched from the shell (UserAssist);
///  - resets, manual clock changes, RAM disks, recreated FiveM / Rockstar identifiers (spoofers).
/// Data the staff needs is stored in the report; clear-cut cases become findings directly.
/// </summary>
internal sealed partial class ExtraTraces(ScanReport report, RuleSet rules)
{
    // ------------------------------------------------------------------ entry point

    public void Collect()
    {
        Guard("UserAssist", ReadUserAssist);
        Guard("historique des commandes", ReadCommandHistory);
        Guard("classes COM", ComRegistrations);
        Guard("dossiers FiveM / GTA", FiveMFolders);
        Guard("identifiants FiveM", RecreatedIdentifiers);
        Guard("applications", Applications);
        Guard("cache DNS", DnsCache);
        Guard("heure système", ClockChanges);
        Guard("réinitialisation", ResetTraces);
        Guard("disques virtuels", VirtualDrives);
        Guard("Discord", () => report.Discord = DiscordTraces.Collect(report.Errors));
        Guard("blocage des pilotes", DriverBlocking);
        Guard("Windows modifié", ModifiedWindows);
    }

    private void Guard(string name, Action step)
    {
        try { step(); }
        catch (Exception e) { report.Errors.Add($"Analyse {name} : {e.Message}"); }
    }

    private void Add(string severity, string category, string title, string? detail, string? path = null, DateTime? time = null) =>
        report.Findings.Add(new Finding { Severity = severity, Category = category, Title = title, Detail = detail, Path = path, Time = time });

    private (string Severity, string Keyword)? Keyword(string text) => Heuristics.MatchKeyword(rules, text);

    // ------------------------------------------------------------------ UserAssist

    /// <summary>Known folder GUIDs that prefix UserAssist paths.</summary>
    private static readonly Dictionary<string, Environment.SpecialFolder> KnownFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        ["{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}"] = Environment.SpecialFolder.System,
        ["{6D809377-6AF0-444B-8957-A3773F02200E}"] = Environment.SpecialFolder.ProgramFiles,
        ["{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}"] = Environment.SpecialFolder.ProgramFilesX86,
        ["{F38BF404-1D43-42F2-9305-67DE0B28FC23}"] = Environment.SpecialFolder.Windows,
        ["{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}"] = Environment.SpecialFolder.SystemX86,
    };

    private void ReadUserAssist()
    {
        using var root = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
        if (root is null) return;
        foreach (var guid in root.GetSubKeyNames())
        {
            using var count = root.OpenSubKey($@"{guid}\Count");
            if (count is null) continue;
            foreach (var encoded in count.GetValueNames())
            {
                if (count.GetValue(encoded) is not byte[] data) continue;
                var entry = ParseUserAssist(Rot13(encoded), data);
                if (entry is not null) report.UserAssist.Add(entry);
            }
        }
        report.UserAssist.Sort((a, b) => Nullable.Compare(b.LastRun, a.LastRun));
        if (report.UserAssist.Count > 500) report.UserAssist.RemoveRange(500, report.UserAssist.Count - 500);
    }

    public static string Rot13(string text)
    {
        var chars = text.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            char c = chars[i];
            if (c is >= 'a' and <= 'z') chars[i] = (char)('a' + (c - 'a' + 13) % 26);
            else if (c is >= 'A' and <= 'Z') chars[i] = (char)('A' + (c - 'A' + 13) % 26);
        }
        return new string(chars);
    }

    /// <summary>Windows 7+ layout: run count at offset 4, last run FILETIME at offset 60 (72-byte value).</summary>
    public static UserAssistEntry? ParseUserAssist(string name, byte[] data)
    {
        if (name.StartsWith("UEME_", StringComparison.OrdinalIgnoreCase) || data.Length < 68) return null;
        string path = name;
        foreach (var (guid, folder) in KnownFolders)
        {
            if (!path.StartsWith(guid, StringComparison.OrdinalIgnoreCase)) continue;
            string resolved = Environment.GetFolderPath(folder);
            if (resolved.Length > 0) path = resolved.TrimEnd('\\') + path[guid.Length..];
            break;
        }
        DateTime? lastRun = null;
        long fileTime = BitConverter.ToInt64(data, 60);
        if (fileTime > 0)
        {
            try { lastRun = DateTime.FromFileTimeUtc(fileTime); } catch (ArgumentOutOfRangeException) { }
        }
        return new UserAssistEntry { Path = path, RunCount = BitConverter.ToInt32(data, 4), LastRun = lastRun };
    }

    // ------------------------------------------------------------------ PowerShell history and Win+R

    private static readonly (Regex Pattern, string Severity, string Reason)[] CommandPatterns =
    {
        (new(@"fsutil(\.exe)?\s+usn\s+deletejournal", RegexOptions.IgnoreCase), "high", "suppression du journal NTFS"),
        (new(@"wevtutil(\.exe)?\s+(cl|clear-log)\b", RegexOptions.IgnoreCase), "high", "effacement d'un journal Windows"),
        (new(@"\b(Clear|Remove|Limit)-EventLog\b", RegexOptions.IgnoreCase), "high", "effacement d'un journal Windows"),
        (new(@"\b(sc(\.exe)?|net(\.exe)?)\s+(stop|config|pause)\s+""?(dps|pcasvc|sysmain|eventlog|bam|diagtrack)\b", RegexOptions.IgnoreCase), "high", "arrêt d'un service qui garde des traces"),
        (new(@"\b(Stop|Set|Suspend)-Service\b.*\b(dps|pcasvc|sysmain|eventlog|bam)\b", RegexOptions.IgnoreCase), "high", "arrêt d'un service qui garde des traces"),
        (new(@"bcdedit.*(testsigning|nointegritychecks|disable_integrity_checks|debug\s+on)", RegexOptions.IgnoreCase), "high", "modification de la sécurité du démarrage"),
        (new(@"\b(del|erase|rd|rmdir|Remove-Item|ri)\b.*\\Prefetch", RegexOptions.IgnoreCase), "high", "suppression du Prefetch"),
        (new(@"\breg(\.exe)?\s+delete\b.*\\(bam|UserAssist|RecentDocs|RunMRU|AppCompat|ShellBag|MuiCache)", RegexOptions.IgnoreCase), "high", "nettoyage de traces dans le registre"),
        (new(@"Remove-Item(Property)?\b.*(UserAssist|\\bam\\|RecentDocs|RunMRU)", RegexOptions.IgnoreCase), "high", "nettoyage de traces dans le registre"),
        (new(@"rundll32(\.exe)?\b.*(-localserver|\{[0-9a-f-]{36}\})", RegexOptions.IgnoreCase), "high", "lancement d'une classe COM par rundll32 (bypass FiveM connu)"),
        (new(@"(VirtualAlloc|CreateRemoteThread|WriteProcessMemory|NtMapViewOfSection)", RegexOptions.IgnoreCase), "high", "injection de code depuis PowerShell"),
        (new(@"\b(Add|Set)-MpPreference\b.*Exclusion", RegexOptions.IgnoreCase), "medium", "ajout d'une exclusion Windows Defender"),
        (new(@"\bSet-MpPreference\b.*Disable", RegexOptions.IgnoreCase), "medium", "désactivation de Windows Defender"),
        (new(@"vssadmin(\.exe)?\s+delete", RegexOptions.IgnoreCase), "medium", "suppression des points de restauration"),
        (new(@"\b(cipher(\.exe)?\s+/w|sdelete)", RegexOptions.IgnoreCase), "medium", "effacement sécurisé de fichiers"),
        (new(@"\b(Set-Date|w32tm\s+/config)\b", RegexOptions.IgnoreCase), "medium", "changement de l'heure système"),
        (new(@"(iex|Invoke-Expression)\b.*(irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|Net\.WebClient)|(irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString)\b.*\|\s*(iex|Invoke-Expression)", RegexOptions.IgnoreCase),
            "medium", "code téléchargé depuis Internet puis exécuté directement"),
    };

    public static (string Severity, string Reason)? ClassifyCommand(string command)
    {
        if (command.Contains("veritas", StringComparison.OrdinalIgnoreCase)) return null; // our own installer
        foreach (var (pattern, severity, reason) in CommandPatterns)
            if (pattern.IsMatch(command)) return (severity, reason);
        return null;
    }

    private void ReadCommandHistory()
    {
        string history = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");
        if (File.Exists(history))
        {
            var lines = File.ReadAllLines(history);
            foreach (var line in lines.Skip(Math.Max(0, lines.Length - 5000)))
                AddCommand("PowerShell", line.Trim());
        }

        using var runMru = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU");
        if (runMru is null) return;
        foreach (var name in runMru.GetValueNames())
        {
            if (name == "MRUList" || runMru.GetValue(name) is not string value) continue;
            string command = value.EndsWith("\\1") ? value[..^2] : value;
            AddCommand("Win+R", command.Trim());
            // Something launched straight from a removable drive, Temp or Downloads through Win+R.
            if (command.Length > 2 && command[1] == ':' && Keyword(command) is { } kw)
                Add(kw.Severity, "Commandes", "Programme suspect lancé par Win+R", $"nom proche de « {kw.Keyword} »", command);
        }
    }

    private void AddCommand(string source, string command)
    {
        if (command.Length == 0 || command.Length > 2000) return;
        if (ClassifyCommand(command) is not { } match) return;
        if (report.Commands.Any(c => c.Command == command && c.Source == source)) return;
        report.Commands.Add(new CommandTrace { Source = source, Command = command, Reason = match.Reason, Severity = match.Severity });
        Add(match.Severity, "Commandes", $"Commande de bypass tapée dans {source}", match.Reason, command);
    }

    // ------------------------------------------------------------------ user COM classes (rundll32 bypass)

    private void ComRegistrations()
    {
        using var clsid = Registry.CurrentUser.OpenSubKey(@"Software\Classes\CLSID");
        if (clsid is null) return;
        foreach (var guid in clsid.GetSubKeyNames())
        {
            foreach (var server in new[] { "InprocServer32", "LocalServer32" })
            {
                using var key = clsid.OpenSubKey($@"{guid}\{server}");
                if (key?.GetValue(null) is not string raw || raw.Trim().Length == 0) continue;
                string path = ExecutablePart(Environment.ExpandEnvironmentVariables(raw));
                if (IsWindowsOrProgramFiles(path)) continue;
                if (IsSquirrelLeftover(path, File.Exists)) continue;

                bool exists = File.Exists(path);
                string where = Heuristics.LocationOf(path) ?? "un dossier utilisateur";
                string detail = $"Classe COM {guid} ({server}) enregistrée pour cet utilisateur, qui lance un programme dans {where}. "
                                + "Technique utilisée par un bypass FiveM connu, lancé via rundll32.";
                if (!exists)
                    Add("high", "Bypass", "Classe COM utilisateur vers un fichier supprimé", detail + " Le fichier a été supprimé.", path);
                else if (Heuristics.LocationOf(path) is not null || Keyword(path) is not null)
                    Add("high", "Bypass", "Classe COM utilisateur suspecte", detail, path);
                else if (!Authenticode.IsSigned(path))
                    Add("medium", "Bypass", "Classe COM utilisateur non signée", detail, path);
            }
        }
    }

    /// <summary>
    /// Discord, Teams, Slack… (Squirrel installers) register a notification COM class pointing to
    /// %LocalAppData%\App\app-1.0.1320\App.exe. After each update the old app-x folder is removed,
    /// so the class points to a "deleted" file. Not a bypass when the app's Update.exe is still there.
    /// </summary>
    public static bool IsSquirrelLeftover(string path, Func<string, bool> fileExists)
    {
        var m = Regex.Match(path, @"^(?<root>.+\\AppData\\Local\\[^\\]+)\\app-\d+(\.\d+)+\\[^\\]+\.exe$", RegexOptions.IgnoreCase);
        return m.Success && fileExists(m.Groups["root"].Value + "\\Update.exe");
    }

    /// <summary>"C:\x\y.exe" -arg  /  C:\x\y.dll,Entry  ->  C:\x\y.exe</summary>
    private static string ExecutablePart(string command)
    {
        string c = command.Trim();
        if (c.StartsWith('"'))
        {
            int end = c.IndexOf('"', 1);
            return end > 0 ? c[1..end] : c.Trim('"');
        }
        var m = Regex.Match(c, @"^.+?\.(exe|dll|ocx|cpl)\b", RegexOptions.IgnoreCase);
        return m.Success ? m.Value : c;
    }

    private static bool IsWindowsOrProgramFiles(string path)
    {
        foreach (var folder in new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
        {
            string root = Environment.GetFolderPath(folder);
            if (root.Length > 0 && path.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------ FiveM / GTA folders (DLL proxying)

    private void FiveMFolders()
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string fivem = Path.Combine(local, "FiveM");
        string app = Path.Combine(fivem, "FiveM.app");
        if (!Directory.Exists(app)) return;

        string system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        void CheckProxyDlls(string folder, string label, string severity)
        {
            if (!Directory.Exists(folder)) return;
            foreach (var dll in Directory.EnumerateFiles(folder, "*.dll"))
            {
                string name = Path.GetFileName(dll);
                if (!File.Exists(Path.Combine(system32, name)) || Authenticode.IsSigned(dll)) continue;
                Add(severity, "FiveM", $"DLL système imitée dans le dossier {label}",
                    $"{name} porte le nom d'une DLL de Windows mais n'est pas signée : technique du « DLL proxy » "
                    + "(le jeu la charge à la place de la vraie, et elle charge le cheat).", dll, SafeWrite(dll));
            }
        }

        CheckProxyDlls(fivem, "FiveM", "high");
        CheckProxyDlls(app, "FiveM", "high");

        string plugins = Path.Combine(app, "plugins");
        if (Directory.Exists(plugins))
        {
            foreach (var file in Directory.EnumerateFiles(plugins, "*", SearchOption.AllDirectories))
            {
                if (!file.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && !file.EndsWith(".asi", StringComparison.OrdinalIgnoreCase)) continue;
                bool known = Keyword(file) is not null;
                if (!known && Authenticode.IsSigned(file)) continue;
                Add(known ? "high" : "medium", "FiveM", "Plugin chargé par FiveM",
                    known ? "Nom de cheat connu dans le dossier plugins de FiveM." : "DLL non signée dans le dossier plugins de FiveM : vérifie ce que c'est (ReShade, cheat…).",
                    file, SafeWrite(file));
            }
        }

        // GTA V folder, from FiveM's own configuration.
        string ini = Path.Combine(app, "CitizenFX.ini");
        if (!File.Exists(ini)) return;
        string? gta = File.ReadAllLines(ini).Select(l => l.Trim())
            .FirstOrDefault(l => l.StartsWith("IVPath=", StringComparison.OrdinalIgnoreCase))?[7..].Trim();
        if (string.IsNullOrEmpty(gta) || !Directory.Exists(gta)) return;
        CheckProxyDlls(gta, "de GTA V", "medium");
        foreach (var asi in Directory.EnumerateFiles(gta, "*.asi"))
            Add("medium", "FiveM", "Script .asi dans le dossier de GTA V",
                "Les .asi sont chargés dans le jeu par un chargeur de scripts : mod solo ou cheat, à vérifier.", asi, SafeWrite(asi));
    }

    private static DateTime? SafeWrite(string path)
    {
        try { return File.GetLastWriteTimeUtc(path); } catch { return null; }
    }

    /// <summary>Spoofers delete the FiveM / Rockstar identifiers to come back after a ban: they are then recreated.</summary>
    private void RecreatedIdentifiers()
    {
        string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string fivemApp = Path.Combine(local, "FiveM", "FiveM.app");
        if (!Directory.Exists(fivemApp)) return;
        DateTime fivemInstalled = Directory.GetCreationTimeUtc(fivemApp);

        var candidates = new[]
        {
            Path.Combine(roaming, "CitizenFX", "kvs"),
            Path.Combine(roaming, "CitizenFX", "ros_id.dat"),
            Path.Combine(local, "DigitalEntitlements"),
        };
        foreach (var path in candidates)
        {
            DateTime? created = Directory.Exists(path) ? Directory.GetCreationTimeUtc(path)
                : File.Exists(path) ? File.GetCreationTimeUtc(path) : null;
            if (created is not { } c) continue;
            if (report.StartedAt - c > TimeSpan.FromDays(7) || c - fivemInstalled < TimeSpan.FromDays(1)) continue;
            Add("medium", "Spoofer", "Identifiant FiveM / Rockstar recréé récemment",
                $"Créé le {c.ToLocalTime():dd/MM/yyyy HH:mm}, bien après l'installation de FiveM : les spoofers suppriment ces fichiers pour contourner un ban.",
                path, c);
        }
    }

    // ------------------------------------------------------------------ applications (loaders shipped as apps)

    private void Applications()
    {
        var since = report.StartedAt.AddDays(-14);
        var views = new[]
        {
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        };
        var ramSoftware = rules.RamDiskSoftware;
        foreach (var (hive, path) in views)
        {
            using var root = hive.OpenSubKey(path);
            if (root is null) continue;
            foreach (var sub in root.GetSubKeyNames())
            {
                using var key = root.OpenSubKey(sub);
                if (key?.GetValue("DisplayName") is not string name || name.Trim().Length == 0) continue;
                string? publisher = key.GetValue("Publisher") as string;
                string? location = key.GetValue("InstallLocation") as string;
                DateTime? installed = null;
                if (key.GetValue("InstallDate") is string d && DateTime.TryParseExact(d, "yyyyMMdd",
                        System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var parsed))
                    installed = parsed.ToUniversalTime();

                if (ramSoftware.FirstOrDefault(r => name.Contains(r, StringComparison.OrdinalIgnoreCase)) is { } ram)
                    Add("medium", "Bypass", "Logiciel de disque virtuel ou de RAM disk installé",
                        $"{name} : un cheat lancé depuis un disque en mémoire ne laisse aucun fichier sur le disque dur.", location);

                var kw = Keyword(name + " " + (location ?? ""));
                if (kw is { } k)
                    Add(k.Severity, "Application", "Application au nom de cheat installée",
                        $"{name} ({publisher ?? "éditeur inconnu"}) : nom proche de « {k.Keyword} »", location, installed);

                if (installed is { } i && i >= since)
                {
                    report.InstalledApps.Add(new InstalledApp { Name = name.Trim(), Publisher = publisher, Location = location, Installed = i });
                    bool userFolder = location is not null && Heuristics.LocationOf(location.TrimEnd('\\') + "\\") is not null;
                    if (kw is null && string.IsNullOrWhiteSpace(publisher) && userFolder)
                        Add("medium", "Application", "Application récente sans éditeur, installée dans un dossier utilisateur",
                            $"{name} installée le {i.ToLocalTime():dd/MM/yyyy} : profil typique d'un loader livré comme application.", location, i);
                }
            }
        }

        // MSI applications removed in the last 7 days (Application log, MsiInstaller 11724).
        var query = new EventLogQuery("Application", PathType.LogName,
            "*[System[Provider[@Name='MsiInstaller'] and (EventID=11724) and TimeCreated[timediff(@SystemTime) <= 604800000]]]")
        { ReverseDirection = true };
        using var reader = new EventLogReader(query);
        for (int n = 0; n < 100; n++)
        {
            using var record = reader.ReadEvent();
            if (record is null) break;
            string product = record.Properties.Count > 0 ? record.Properties[0].Value?.ToString() ?? "?" : "?";
            DateTime? when = record.TimeCreated?.ToUniversalTime();
            report.InstalledApps.Add(new InstalledApp { Name = product, Uninstalled = when });
            if (Keyword(product) is { } k)
                Add(k.Severity, "Application", "Application au nom de cheat désinstallée récemment", $"nom proche de « {k.Keyword} »", product, when);
        }
        report.InstalledApps.Sort((a, b) => Nullable.Compare(b.Installed ?? b.Uninstalled, a.Installed ?? a.Uninstalled));
    }

    // ------------------------------------------------------------------ DNS cache (only cheat domains are kept)

    [GeneratedRegex(@"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\b", RegexOptions.IgnoreCase)]
    private static partial Regex DomainPattern();

    /// <summary>Domains from <paramref name="text"/> that are, or are under, one of the listed domains.</summary>
    public static List<(string Domain, string Severity)> MatchDomains(string text, KeywordRules domains)
    {
        var found = new List<(string, string)>();
        foreach (Match m in DomainPattern().Matches(text))
        {
            string d = m.Value.ToLowerInvariant().TrimEnd('.');
            foreach (var (list, severity) in new[] { (domains.High, "high"), (domains.Medium, "medium") })
            {
                var rule = list.FirstOrDefault(r => d == r || d.EndsWith("." + r));
                if (rule is null) continue;
                if (!found.Any(f => f.Item1 == d)) found.Add((d, severity));
                break;
            }
        }
        return found;
    }

    private void DnsCache()
    {
        if (rules.Domains.High.Count + rules.Domains.Medium.Count == 0) return;
        var psi = new ProcessStartInfo("ipconfig", "/displaydns")
        {
            RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true,
            StandardOutputEncoding = Encoding.Latin1,
        };
        using var process = Process.Start(psi);
        if (process is null) return;
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit(15000);
        foreach (var (domain, severity) in MatchDomains(output, rules.Domains))
            Add(severity, "Réseau", $"Site de cheat contacté récemment : {domain}",
                severity == "high" ? "Domaine d'un cheat connu présent dans le cache DNS : ce PC l'a contacté depuis le dernier démarrage."
                    : "Domaine lié aux loaders de cheats (système de licence ou forum) présent dans le cache DNS.");
    }

    // ------------------------------------------------------------------ clock, reset, RAM disks

    private void ClockChanges()
    {
        // Security 4616 "The system time was changed": ignore the time service and small adjustments.
        var query = new EventLogQuery("Security", PathType.LogName,
            "*[System[(EventID=4616) and TimeCreated[timediff(@SystemTime) <= 604800000]]]")
        { ReverseDirection = true };
        using var reader = new EventLogReader(query);
        for (int n = 0; n < 200; n++)
        {
            using var record = reader.ReadEvent();
            if (record is null) break;
            var p = record.Properties;
            if (p.Count < 8) continue;
            string process = p[7].Value?.ToString() ?? "";
            if (process.Length == 0 || process.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase)
                || process.Contains("vmtoolsd", StringComparison.OrdinalIgnoreCase) || process.Contains("VBoxService", StringComparison.OrdinalIgnoreCase)) continue;
            if (p[4].Value is DateTime before && p[5].Value is DateTime after && Math.Abs((after - before).TotalMinutes) < 2) continue;
            Add("medium", "Altération", "Heure système changée à la main",
                $"Par {Path.GetFileName(process)}. Changer l'heure brouille les dates de toutes les traces.", process, record.TimeCreated?.ToUniversalTime());
        }
    }

    private void ResetTraces()
    {
        string drive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";
        string sysReset = Path.Combine(drive, "$SysReset");
        if (Directory.Exists(sysReset) && report.StartedAt - Directory.GetLastWriteTimeUtc(sysReset) < TimeSpan.FromDays(30))
        {
            var when = Directory.GetLastWriteTimeUtc(sysReset);
            Add("medium", "Contexte", "PC réinitialisé récemment",
                $"« Réinitialiser ce PC » utilisé vers le {when.ToLocalTime():dd/MM/yyyy}. Une réinitialisation efface presque toutes les traces.", sysReset, when);
        }
        string old = Path.Combine(drive, "Windows.old");
        if (Directory.Exists(old) && report.StartedAt - Directory.GetCreationTimeUtc(old) < TimeSpan.FromDays(30))
        {
            var when = Directory.GetCreationTimeUtc(old);
            Add("low", "Contexte", "Windows réinstallé ou mis à niveau récemment",
                "Le dossier Windows.old date de moins de 30 jours (grosse mise à jour ou réinstallation).", old, when);
        }
    }

    // ------------------------------------------------------------------ systems that block drivers / modified Windows

    [GeneratedRegex(@"(?:[A-Za-z]:|\\Device\\HarddiskVolume\d+)\\[^\r\n""<>|*?]+?\.(?:sys|dll|exe)", RegexOptions.IgnoreCase)]
    private static partial Regex FileInText();

    /// <summary>
    /// Some "clean" systems prepared for checks refuse to load drivers (scanners, anti-cheats).
    /// Looks at Code Integrity blocks of the last 7 days, custom WDAC policies and device-install bans.
    /// </summary>
    private void DriverBlocking()
    {
        var blocked = new Dictionary<string, DateTime?>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var query = new EventLogQuery("Microsoft-Windows-CodeIntegrity/Operational", PathType.LogName,
                "*[System[(EventID=3077 or EventID=3033 or EventID=3023 or EventID=3004) and TimeCreated[timediff(@SystemTime) <= 604800000]]]")
            { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            for (int n = 0; n < 300; n++)
            {
                using var record = reader.ReadEvent();
                if (record is null) break;
                string text;
                try { text = record.FormatDescription() ?? ""; } catch { text = ""; }
                if (text.Length == 0) text = string.Join(" ", record.Properties.Select(p => p.Value?.ToString()));
                foreach (Match m in FileInText().Matches(text))
                    blocked.TryAdd(m.Value, record.TimeCreated?.ToUniversalTime());
            }
        }
        catch (EventLogNotFoundException) { }

        var drivers = blocked.Where(b => b.Key.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)).ToList();
        var anticheats = drivers.Where(d => rules.AnticheatDrivers.Any(a => d.Key.Contains(a, StringComparison.OrdinalIgnoreCase))).ToList();
        // A blocked load of a known vulnerable mapper driver = a caught kdmapper / kernel-cheat attempt.
        var mappers = drivers.Where(d => rules.VulnerableDrivers.High.Any(v => d.Key.Contains(Path.GetFileNameWithoutExtension(v), StringComparison.OrdinalIgnoreCase))).ToList();
        if (mappers.Count > 0)
            Add("high", "Bypass", "Tentative de chargement d'un pilote vulnérable bloquée par Windows",
                "Windows a refusé " + string.Join(", ", mappers.Select(m => Path.GetFileName(m.Key)))
                + " : c'est un pilote vulnérable connu que les loaders de cheats (kdmapper) utilisent pour injecter un cheat dans le noyau. Quelqu'un a essayé de charger un cheat kernel sur ce PC.",
                mappers[0].Key, mappers[0].Value);
        if (anticheats.Count > 0)
            Add("high", "Bypass", "Windows bloque le pilote d'un anti-cheat",
                "Pilote(s) refusé(s) : " + string.Join(", ", anticheats.Select(a => Path.GetFileName(a.Key)))
                + ". Un système qui empêche les anti-cheats de se charger est préparé pour tricher ou pour passer un check.",
                anticheats[0].Key, anticheats[0].Value);
        if (drivers.Count > 0)
            Add("medium", "Bypass", $"Windows a refusé de charger {drivers.Count} pilote(s) cette semaine",
                "Refusé(s) par la politique de code : " + string.Join(", ", drivers.Take(8).Select(d => Path.GetFileName(d.Key)))
                + ". Un Windows qui bloque les pilotes empêche aussi les scanners et anti-cheats qui en utilisent.",
                drivers[0].Key, drivers[0].Value);

        string ci = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "CodeIntegrity");
        string siPolicy = Path.Combine(ci, "SiPolicy.p7b");
        if (File.Exists(siPolicy))
            Add("medium", "Bypass", "Politique de contrôle des applications (WDAC) personnalisée",
                "SiPolicy.p7b est présent : une politique décide quels pilotes et programmes Windows accepte. "
                + "Normal en entreprise, rare sur un PC de joueur.", siPolicy, SafeWrite(siPolicy));

        using var restrictions = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions");
        if (restrictions is not null && restrictions.GetValueNames().Any(v => restrictions.GetValue(v) is int i && i != 0))
            Add("medium", "Bypass", "Installation de pilotes ou de périphériques interdite par une stratégie",
                "Une stratégie Windows bloque l'installation de périphériques / pilotes : "
                + string.Join(", ", restrictions.GetValueNames()) + ".");
    }

    private void ModifiedWindows()
    {
        if (rules.ModifiedOsMarkers.Count == 0) return;
        var texts = new List<string>();
        using (var nt = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
            foreach (var v in new[] { "RegisteredOwner", "RegisteredOrganization", "ProductName", "EditionID" })
                if (nt?.GetValue(v) is string t) texts.Add(t);
        using (var oem = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\OEMInformation"))
            foreach (var v in new[] { "Manufacturer", "Model", "SupportURL", "SupportPhone" })
                if (oem?.GetValue(v) is string t) texts.Add(t);
        foreach (var name in new[] { "AtlasOS", "ReviOS" })
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\{name}");
            if (key is not null) texts.Add(name);
        }
        try
        {
            // Builds like "Windows X-Lite" also rename the system drive.
            string root = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";
            string label = new DriveInfo(root).VolumeLabel;
            if (!string.IsNullOrWhiteSpace(label)) texts.Add(label);
        }
        catch { }
        string all = string.Join(" | ", texts);
        var marker = rules.ModifiedOsMarkers.FirstOrDefault(m => all.Contains(m, StringComparison.OrdinalIgnoreCase));
        if (marker is null) return;
        Add("medium", "Contexte", $"Windows modifié détecté ({marker})",
            "Ces versions allégées de Windows coupent souvent les services et journaux qui gardent des traces (DPS, PcaSvc, SysMain…). "
            + "Certaines sont utilisées pour passer les PC checks.", all);
    }

    private void VirtualDrives()
    {
        foreach (var d in DriveInfo.GetDrives())
        {
            if (d.DriveType != DriveType.Ram) continue;
            Add("high", "Bypass", $"Disque en mémoire (RAM disk) monté : {d.Name}",
                "Tout ce qui est lancé depuis un RAM disk disparaît à l'extinction sans laisser de fichier.", d.Name);
        }
    }
}
