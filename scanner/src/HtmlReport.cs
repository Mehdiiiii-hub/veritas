using System.Diagnostics;
using System.Net;
using System.Text;

namespace Veritas.Scanner;

/// <summary>Self-contained HTML report for local scans (no network, no external file).</summary>
internal static class HtmlReport
{
    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
    private static string OnOff(bool? value) => value switch { true => "Activé", false => "<b>Désactivé</b>", _ => "Inconnu" };
    private static readonly Dictionary<string, string> TimelineKinds = new()
    {
        ["alert"] = "Alerte", ["usb"] = "USB", ["discord"] = "Discord", ["execution"] = "Exécution", ["file"] = "Fichier", ["install"] = "Installation",
    };

    private static string BootLine(OsInfo os)
    {
        if (os.BootCurrent is null) return "—";
        var e = os.FirmwareEntries.FirstOrDefault(x => x.Id == os.BootCurrent);
        string text = e is null ? $"{os.BootCurrent} (entrée disparue)" : $"{e.Description}" + (e.Path is null ? "" : $" → {e.Path}");
        if (os.RemovableEfiFiles.Count > 0) text += $" · {os.RemovableEfiFiles.Count} programme(s) EFI sur clé USB";
        return text;
    }

    private static string Date(DateTime? d) => d is { } v ? v.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss") : "—";

    private static readonly Dictionary<string, (string Label, string Css)> Severities = new()
    {
        ["high"] = ("Élevée", "red"), ["medium"] = ("Moyenne", "amber"), ["low"] = ("Faible", "blue"), ["info"] = ("Info", "grey"),
    };

    private static readonly Dictionary<string, (string Label, string Hint, string Css)> Verdicts = new()
    {
        ["detected"] = ("DÉTECTÉ", "Une signature de cheat connue a été trouvée.", "red"),
        ["suspect"] = ("SUSPECT", "Aucune signature connue, mais des traces graves sont à vérifier.", "red"),
        ["incomplete"] = ("INCOMPLET", "Une partie de l'analyse n'a pas pu aller au bout : ne conclus pas à un PC clean.", "amber"),
        ["clean"] = ("CLEAN", "Aucune signature ni trace grave trouvée.", "green"),
    };

    public static string Save(ScanReport report, string? folder)
    {
        folder ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "Veritas");
        Directory.CreateDirectory(folder);
        string stem = $"Veritas-{report.System.MachineName}-{report.FinishedAt.ToLocalTime():yyyyMMdd-HHmmss}";
        string html = Path.Combine(folder, stem + ".html");
        File.WriteAllText(html, Build(report), Encoding.UTF8);
        File.WriteAllText(Path.Combine(folder, stem + ".json"),
            System.Text.Json.JsonSerializer.Serialize(report, Json.Report), Encoding.UTF8);
        return html;
    }

    /// <summary>Opens the report through explorer.exe so the browser does not run elevated.</summary>
    public static void Open(string path)
    {
        try { Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = false }); }
        catch { /* the path is printed anyway */ }
    }

    public static string Build(ScanReport r)
    {
        var (vLabel, vHint, vCss) = Verdicts.GetValueOrDefault(r.Verdict ?? "", ("—", "", "grey"));
        int alerts = r.Findings.Count(f => f.Severity is "high" or "medium");
        var sb = new StringBuilder();

        sb.Append($$"""
            <!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Veritas — {{E(r.System.MachineName)}}</title>
            <style>
            :root{--bg:#0b0c10;--s:#12141a;--b:#242833;--t:#e6e8ee;--m:#8b91a1;--red:#f0506e;--green:#2fbf71;--amber:#f2a93b;--blue:#4c9ffe;--grey:#8b91a1}
            *{box-sizing:border-box;margin:0;padding:0}body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--t);padding:32px 20px 60px}
            main{max-width:1100px;margin:0 auto;display:flex;flex-direction:column;gap:18px}
            h1{font-size:22px}h2{font-size:15px}.muted{color:var(--m)}.mono{font-family:Consolas,monospace;font-size:12.5px;word-break:break-all}
            .card{background:var(--s);border:1px solid var(--b);border-radius:10px;overflow:hidden}.head{padding:14px 18px;border-bottom:1px solid var(--b);display:flex;gap:8px;align-items:baseline}
            table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:9px 14px;border-bottom:1px solid var(--b);vertical-align:top}
            th{font-size:11.5px;color:#5c6273;text-transform:uppercase;letter-spacing:.5px}tr:last-child td{border-bottom:0}
            .empty{padding:22px;text-align:center;color:#5c6273}
            .badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11.5px;font-weight:700;text-transform:uppercase;white-space:nowrap}
            .badge.red{background:#f0506e1f;color:var(--red)}.badge.amber{background:#f2a93b1f;color:var(--amber)}.badge.blue{background:#4c9ffe1f;color:var(--blue)}
            .badge.green{background:#2fbf711f;color:var(--green)}.badge.grey{background:#8b91a11f;color:var(--grey)}
            .verdict{padding:22px 24px;border-radius:12px;border:1px solid;display:flex;justify-content:space-between;gap:20px;flex-wrap:wrap}
            .verdict.red{background:#f0506e14;border-color:#f0506e59;color:var(--red)}.verdict.green{background:#2fbf7112;border-color:#2fbf714d;color:var(--green)}
            .verdict.amber,.verdict.grey{background:#f2a93b12;border-color:#f2a93b4d;color:var(--amber)}
            .big{font-size:26px;font-weight:800;letter-spacing:1px}.facts{display:flex;gap:26px;color:var(--m)}.facts b{display:block;color:var(--t);font-size:18px}
            dl{display:grid;grid-template-columns:180px 1fr;gap:8px 16px;padding:18px}dt{color:#5c6273}
            </style></head><body><main>
            <div><h1>Rapport Veritas</h1><p class="muted">{{E(r.System.MachineName)}} · {{E(r.System.UserName)}} · {{Date(r.FinishedAt)}} · règles {{E(r.RulesVersion)}}</p></div>
            <div class="verdict {{vCss}}"><div><div class="big">{{vLabel}}</div><div>{{E(vHint)}}</div></div>
            <div class="facts"><div><b>{{r.Detections.Count}}</b>signatures</div><div><b>{{alerts}}</b>alertes</div>
            <div><b>{{r.ProcessScans.Sum(s => s.BytesScanned) / (1024 * 1024)}} Mo</b>mémoire lue</div><div><b>{{r.DurationMs / 1000.0:0.0}} s</b>durée</div></div></div>
            """);

        Table(sb, "Alertes", new[] { "Gravité", "Catégorie", "Alerte", "Détail", "Date" },
            r.Findings.Select(f =>
            {
                var (label, css) = Severities.GetValueOrDefault(f.Severity, ("?", "grey"));
                string detail = E(f.Detail) + (f.Path is null ? "" : $"<div class=\"mono\">{E(f.Path)}</div>");
                return new[] { $"<span class=\"badge {css}\">{label}</span>", E(f.Category), $"<b>{E(f.Title)}</b>", detail, Date(f.Time) };
            }), "Aucune alerte.");

        Table(sb, "Signatures détectées", new[] { "Type", "Client", "Processus / Source", "String", "Détail" },
            r.Detections.Select(d => new[]
            {
                d.Type switch
                {
                    "sha1" => "<span class=\"badge red\">SHA-1</span>",
                    "pe" => "<span class=\"badge red\">Fichier (PE)</span>",
                    _ => "<span class=\"badge red\">Mémoire</span>",
                },
                $"<b>{E(d.Client)}</b>",
                E(d.Type != "memory" ? d.Source : $"{d.Process} (PID {d.Pid})"),
                $"<span class=\"mono\">{E(d.Value)}</span>",
                d.Type != "memory"
                    ? $"<span class=\"mono\">{E(d.Path)}</span>"
                    : E($"{d.Encoding}, {d.Hits} occurrence(s)")
                      + string.Concat((d.Contexts ?? new()).Select(c => $"<div class=\"mono\">{E(c)}</div>")),
            }), "Aucune signature connue trouvée.");

        Table(sb, "Chronologie (alertes 14 jours, autres traces 3 jours)", new[] { "Date", "Type", "Événement" },
            r.Timeline.Select(t =>
            {
                string kind = TimelineKinds.GetValueOrDefault(t.Kind, t.Kind);
                string badge = t.Severity is null ? E(kind)
                    : $"<span class=\"badge {Severities.GetValueOrDefault(t.Severity, ("?", "grey")).Item2}\">{E(kind)}</span>";
                string text = (t.Severity is null ? E(t.Text) : $"<b>{E(t.Text)}</b>")
                              + (t.Path is null ? "" : $"<div class=\"mono\">{E(t.Path)}</div>");
                return new[] { Date(t.Time), badge, text };
            }), "Aucune trace datée récente.");

        Table(sb, "Discord : fichiers reçus, téléchargés ou cachés", new[] { "Date", "Origine", "Fichier", "Adresse / emplacement" },
            r.Discord.Select(d => new[]
            {
                Date(d.Time),
                d.Kind switch { "download" => "Téléchargé", "cache" => "Cache Discord", _ => "Dossier Discord" },
                $"<span class=\"mono\">{E(d.Name)}</span>" + (d.Signed == false ? " <b>(non signé)</b>" : ""),
                $"<span class=\"mono\">{E(d.Path ?? d.Url ?? "")}</span>",
            }), "Aucun programme ni archive venu de Discord.");

        Table(sb, "Programmes lancés (mémoire DPS / PcaSvc)", new[] { "État", "Programme", "Compilé le (DPS)", "Source" },
            r.ExecutionTraces.Select(t => new[]
            {
                t.Exists switch
                {
                    false => "<span class=\"badge amber\">Supprimé</span>",
                    true when t.Signed == true => "<span class=\"badge green\">Signé</span>",
                    true => "<span class=\"badge blue\">Non signé</span>",
                    _ => "<span class=\"badge grey\">Nom seul</span>",
                },
                $"<span class=\"mono\">{E(t.Path ?? t.Name)}</span>",
                $"<span class=\"mono\">{E(t.Compiled ?? "—")}</span>",
                E(string.Join(", ", t.Sources)),
            }), "Aucune trace retrouvée (services arrêtés ou PC redémarré).");

        Table(sb, "Journal NTFS : exécutables créés, renommés, supprimés (7 jours)", new[] { "Date", "Action", "Fichier", "Ancien nom" },
            r.FileEvents.Select(e => new[]
            {
                Date(e.Time),
                e.Action switch
                {
                    "renamed" => "<span class=\"badge amber\">Renommé</span>",
                    "deleted" => "<span class=\"badge red\">Supprimé</span>",
                    _ => "<span class=\"badge blue\">Créé</span>",
                },
                $"<span class=\"mono\">{E(e.FullPath)}</span>",
                e.OldName is null ? "—" : $"<span class=\"mono\">{E(e.OldName)}</span>",
            }), "Aucun événement (journal désactivé ou vide).");

        Table(sb, "Commandes de contournement (PowerShell, Win+R)", new[] { "Gravité", "Source", "Commande", "Pourquoi" },
            r.Commands.Select(c =>
            {
                var (label, css) = Severities.GetValueOrDefault(c.Severity, ("?", "grey"));
                return new[] { $"<span class=\"badge {css}\">{label}</span>", E(c.Source), $"<span class=\"mono\">{E(c.Command)}</span>", E(c.Reason) };
            }), "Aucune commande de contournement.");

        Table(sb, "Applications installées (14 j) et désinstallées (7 j)", new[] { "Application", "Éditeur", "Emplacement", "Installée", "Désinstallée" },
            r.InstalledApps.Select(a => new[]
            {
                $"<b>{E(a.Name)}</b>", E(a.Publisher ?? "—"), $"<span class=\"mono\">{E(a.Location ?? "—")}</span>", Date(a.Installed), Date(a.Uninstalled),
            }), "Aucune application récente.");

        Table(sb, "Programmes lancés par l'utilisateur (UserAssist)", new[] { "Dernier lancement", "Lancements", "Programme" },
            r.UserAssist.Take(150).Select(u => new[] { Date(u.LastRun), u.RunCount.ToString(), $"<span class=\"mono\">{E(u.Path)}</span>" }),
            "Aucune entrée UserAssist (vidé ?).");

        Table(sb, "Clés USB et disques externes (historique)", new[] { "État", "Périphérique", "Dernière connexion", "Dernier retrait", "Première fois" },
            r.UsbDevices.Select(u => new[]
            {
                u.Present ? "<span class=\"badge green\">Branché</span>" : "<span class=\"badge grey\">Débranché</span>",
                $"<b>{E(u.Name)}</b><div class=\"mono\">{E(u.Serial)}</div>",
                Date(u.LastArrival), Date(u.LastRemoval), Date(u.FirstInstalled),
            }), "Aucune clé USB enregistrée.");

        Table(sb, "Pilotes kernel à examiner", new[] { "État", "Pilote", "Signature", "Installé le" },
            r.Drivers.Select(d => new[]
            {
                d.Loaded ? "<span class=\"badge blue\">Chargé</span>" : "<span class=\"badge grey\">Service</span>",
                $"<span class=\"mono\">{E(d.Path)}</span>",
                d.Exists == false ? "<span class=\"badge amber\">Fichier absent</span>"
                    : d.Signed switch { true => "<span class=\"badge green\">Signé</span>", false => "<span class=\"badge red\">Non signé</span>", _ => "—" },
                Date(d.Installed),
            }), "Aucun pilote hors Windows.");

        Table(sb, "Processus analysés", new[] { "Processus", "PID", "Statut", "Mémoire lue", "Durée" },
            r.ProcessScans.Select(s => new[]
            {
                E(s.Name), s.Pid?.ToString() ?? "—",
                s.Status == "ok" ? "<span class=\"badge green\">OK</span>" : $"<span class=\"badge amber\">{E(s.Status)}</span>",
                $"{s.BytesScanned / (1024 * 1024)} Mo", $"{s.DurationMs} ms",
            }), "Aucun processus analysé.");

        Table(sb, "Exécutions récentes (BAM)", new[] { "Dernière exécution", "Programme" },
            r.Bam.Select(b => new[] { Date(b.LastRun), $"<span class=\"mono\">{E(b.Path)}</span>" }), "Aucune entrée BAM.");

        Table(sb, "Amcache : programmes vus par Windows, avec leur SHA-1", new[] { "Enregistré le", "Programme", "SHA-1", "Éditeur / produit" },
            r.Amcache.Take(300).Select(a => new[]
            {
                Date(a.Recorded), $"<span class=\"mono\">{E(a.Path)}</span>" + (a.Exists == false ? " <b>(supprimé)</b>" : ""),
                $"<span class=\"mono\">{E(a.Sha1 ?? "—")}</span>", E(string.Join(" · ", new[] { a.Publisher, a.Product }.Where(x => x is not null))),
            }), "Amcache vide ou illisible.");

        Table(sb, "Prefetch", new[] { "Dernier lancement", "Lancements", "Programme", "Fichiers chargés hors Windows" },
            r.Prefetch.Take(300).Select(p => new[]
            {
                Date(p.LastRuns.Count > 0 ? p.LastRuns[0] : p.LastWrite), p.RunCount > 0 ? p.RunCount.ToString() : "—",
                $"<span class=\"mono\">{E(p.Path ?? p.Name)}</span>" + (p.FromMissingVolume ? " <b>(disque absent)</b>" : ""),
                $"<span class=\"mono\">{E(string.Join(" · ", p.Loaded.Take(6)))}</span>",
            }), "Prefetch vide ou désactivé.");

        var sys = r.System;
        sb.Append($"""
            <div class="card"><div class="head"><h2>Système</h2></div><dl>
            <dt>Windows</dt><dd>{E(sys.OsVersion)}</dd><dt>Installé le</dt><dd>{Date(sys.InstallDate)}</dd>
            <dt>Dernier démarrage</dt><dd>{Date(sys.LastBoot)}</dd><dt>Corbeille modifiée</dt><dd>{Date(r.RecycleBin.LastModified)}</dd>
            <dt>Analyse</dt><dd>{(r.Deep is { } dp
                ? E($"approfondie : {dp.FilesSeen:N0} fichiers vus, {dp.ExecutablesChecked:N0} exécutables, {dp.ProcessesScanned} processus ({dp.MemoryScanned / (1024 * 1024):N0} Mo)")
                : "rapide (--rapide)")}</dd>
            <dt>Disque de Windows</dt><dd>{E(r.Os.SystemBus ?? "inconnu")}{(r.Os.Portable ? " (Windows To Go)" : "")}</dd>
            <dt>FiveM sur ce Windows</dt><dd>{(r.Os.FiveMInstalled ? "dernière session : " + Date(r.Os.FiveMLastUsed) : "<b>non installé</b>")}</dd>
            <dt>Autres Windows</dt><dd>{(r.Os.OtherWindows.Count == 0 ? "aucun" : E(string.Join(" · ", r.Os.OtherWindows.Select(o => $"{o.Location} (utilisé {Date(o.LastUsed)}, FiveM {Date(o.FiveMLastUsed)})"))))}</dd>
            <dt>Démarrage {E(r.Os.FirmwareMode ?? "")}</dt><dd>{E(r.Os.FirmwareEntries.Count == 0 ? "—" : string.Join(" · ", r.Os.FirmwareEntries.Where(f => f.Path is not null).Select(f => $"{f.Description} → {f.Path}")))}</dd>
            <dt>Ce démarrage</dt><dd>{E(BootLine(r.Os))}</dd>
            <dt>Entrées de démarrage</dt><dd>{E(r.Os.BootEntries.Count == 0 ? "—" : string.Join(" · ", r.Os.BootEntries))}</dd>
            <dt>Secure Boot</dt><dd>{OnOff(r.Security.SecureBoot)}</dd>
            <dt>Test signing</dt><dd>{(r.Security.TestSigning ? "<b>Activé</b>" : "Désactivé")}</dd>
            <dt>Intégrité mémoire (HVCI)</dt><dd>{OnOff(r.Security.MemoryIntegrity)}</dd>
            <dt>Blocage pilotes vulnérables</dt><dd>{OnOff(r.Security.VulnerableDriverBlocklist)}</dd>
            <dt>Defender temps réel</dt><dd>{OnOff(r.Security.DefenderRealtime)}</dd>
            <dt>Services (démarrage)</dt><dd>{E(string.Join(" · ", r.Security.ServiceStarts.Select(kv => $"{kv.Key} {Date(kv.Value)}")))}</dd>
            <dt>Machine virtuelle</dt><dd>{(sys.VmIndicators.Count > 0 ? E(string.Join(", ", sys.VmIndicators)) : "Non détectée")}</dd>
            <dt>Scanner</dt><dd>Veritas {E(r.ScannerVersion)}</dd></dl></div>
            """);

        Table(sb, "Erreurs du scanner", new[] { "Message" }, r.Errors.Select(e => new[] { $"<span class=\"mono\">{E(e)}</span>" }), "Aucune erreur.");

        sb.Append("<p class=\"muted\">Une alerte est une piste à vérifier, pas une preuve à elle seule.</p></main></body></html>");
        return sb.ToString();
    }

    private static void Table(StringBuilder sb, string title, string[] headers, IEnumerable<string[]> rows, string empty)
    {
        var list = rows.ToList();
        sb.Append($"<div class=\"card\"><div class=\"head\"><h2>{E(title)}</h2><span class=\"muted\">{list.Count}</span></div>");
        if (list.Count == 0) { sb.Append($"<div class=\"empty\">{E(empty)}</div></div>"); return; }
        sb.Append("<table><thead><tr>");
        foreach (var h in headers) sb.Append($"<th>{E(h)}</th>");
        sb.Append("</tr></thead><tbody>");
        foreach (var row in list)
        {
            sb.Append("<tr>");
            foreach (var cell in row) sb.Append($"<td>{cell}</td>");
            sb.Append("</tr>");
        }
        sb.Append("</tbody></table></div>");
    }
}
