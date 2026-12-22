namespace Veritas.Scanner;

internal sealed class TimelineEvent
{
    public DateTime Time { get; set; }
    /// <summary>usb | execution | file | install | alert</summary>
    public string Kind { get; set; } = "";
    public string Text { get; set; } = "";
    public string? Path { get; set; }
    /// <summary>Set for alerts: high | medium | low.</summary>
    public string? Severity { get; set; }
}

/// <summary>
/// Puts every dated trace on one line of time, so the staff reads a story instead of a list:
/// "USB key plugged → program run from it → deleted → cleaner run".
/// </summary>
internal static class Timeline
{
    public const int MaxEvents = 400;

    public static List<TimelineEvent> Build(ScanReport r)
    {
        DateTime now = r.StartedAt;
        var events = new List<TimelineEvent>();
        void Add(DateTime? time, string kind, string text, string? path = null, string? severity = null)
        {
            if (time is not { } t || t > now.AddHours(1)) return;
            TimeSpan window = severity is "high" or "medium" ? TimeSpan.FromDays(14) : TimeSpan.FromDays(3);
            if (now - t > window) return;
            events.Add(new TimelineEvent { Time = t, Kind = kind, Text = text, Path = path, Severity = severity });
        }
        static bool Ordinary(string? path)
        {
            if (path is null) return true;
            string p = path.ToLowerInvariant();
            return p.Contains(@"\windows\") || p.Contains(@"\program files") || p.Contains(@"\windowsapps\")
                   || p.Contains(@"\programdata\microsoft\") || p.Contains(@"\appdata\local\microsoft\");
        }

        foreach (var f in r.Findings.Where(f => f.Severity is "high" or "medium"))
            Add(f.Time, "alert", f.Title + (f.Detail is null ? "" : " : " + Shorten(f.Detail, 160)), f.Path, f.Severity);

        foreach (var u in r.UsbDevices)
        {
            Add(u.FirstInstalled, "usb", $"Première connexion : {u.Name}");
            Add(u.LastArrival, "usb", $"Branché : {u.Name}");
            Add(u.LastRemoval, "usb", $"Débranché : {u.Name}");
        }

        var runs = new List<(DateTime Time, string Path, string Source)>();
        foreach (var p in r.Prefetch.Where(p => p.Path is not null && !Ordinary(p.Path)))
            foreach (var t in p.LastRuns) runs.Add((t, p.Path!, "Prefetch"));
        foreach (var b in r.Bam.Where(b => !Ordinary(b.Path))) runs.Add((b.LastRun, b.Path, "BAM"));
        foreach (var u in r.UserAssist.Where(u => u.LastRun is not null && !Ordinary(u.Path))) runs.Add((u.LastRun!.Value, u.Path, "UserAssist"));
        // The same launch is often seen by several sources a few seconds apart: keep one line per program and minute.
        foreach (var g in runs.GroupBy(x => (Name: FileName(x.Path).ToLowerInvariant(), Minute: x.Time.Ticks / TimeSpan.TicksPerMinute)))
        {
            var first = g.OrderBy(x => x.Time).First();
            Add(first.Time, "execution", $"Lancé : {FileName(first.Path)} ({string.Join(", ", g.Select(x => x.Source).Distinct())})", first.Path);
        }

        foreach (var a in r.Amcache.Where(a => !Ordinary(a.Path)))
            Add(a.Recorded, "execution", $"Vu par Windows (Amcache) : {FileName(a.Path)}"
                + (a.Exists == false ? " — supprimé depuis" : ""), a.Path);

        // Updates (Discord, EA, NVIDIA…) touch dozens of files in the same second: one line per burst, not fifty.
        foreach (var burst in r.FileEvents.GroupBy(e => e.Time.Ticks / TimeSpan.TicksPerSecond))
        {
            var list = burst.ToList();
            if (list.Count > 6)
            {
                string folder = list.Select(e => e.Folder).FirstOrDefault(f => f is not null) ?? "(dossier supprimé)";
                Add(list[0].Time, "file", $"{list.Count} fichiers créés / supprimés en même temps (mise à jour ou installation)", folder);
                continue;
            }
            foreach (var e in list)
            {
                string verb = e.Action switch { "created" => "Créé", "deleted" => "Supprimé", "renamed" => "Renommé", _ => e.Action };
                Add(e.Time, "file", e.OldName is null ? $"{verb} : {e.Name}" : $"{verb} : {e.OldName} → {e.Name}", e.FullPath);
            }
        }

        foreach (var d in r.Discord)
            Add(d.Time, "discord", d.Kind switch
            {
                "download" => $"Téléchargé depuis Discord : {d.Name}",
                "cache" => $"Pièce jointe Discord : {d.Name}",
                _ => $"Fichier ajouté dans Discord : {d.Name}",
            }, d.Path ?? d.Url);

        foreach (var app in r.InstalledApps)
        {
            Add(app.Installed, "install", $"Installé : {app.Name}", app.Location);
            Add(app.Uninstalled, "install", $"Désinstallé : {app.Name}", app.Location);
        }

        // Most recent first; alerts win when the list is cut.
        return events
            .OrderByDescending(e => e.Severity is null ? 0 : 1).ThenByDescending(e => e.Time)
            .Take(MaxEvents)
            .OrderByDescending(e => e.Time)
            .ToList();
    }

    /// <summary>Windows paths on any OS (also handles \VOLUME{…}\ and \Device\ paths).</summary>
    private static string FileName(string path) => path[(path.LastIndexOfAny(new[] { '\\', '/' }) + 1)..];

    private static string Shorten(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";
}
