using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Veritas.Scanner;

internal static partial class Program
{
    public static readonly string Version =
        typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";

    private const string Usage = """
          Usage : veritas <commande> [options]

            scan               Analyse complète de ce PC, rapport HTML local (rien n'est envoyé)
              --out DOSSIER    Où enregistrer le rapport (défaut : Documents\Veritas)
              --no-open        Ne pas ouvrir le rapport à la fin
              --no-update      Ne pas chercher de nouvelles règles avant le scan
              --rapide         Scan rapide (quelques secondes) au lieu du scan approfondi

            check              Check demandé par un staff : PIN + envoi du rapport au panel
              --panel URL      Adresse du panel (défaut : celle compilée dans l'exe)
              --pin PIN        PIN du check (sinon demandé)
              --save FICHIER   Garde aussi une copie locale du rapport JSON
              --rapide         Scan rapide au lieu du scan approfondi

            update             Télécharge la dernière version des règles de détection
            version            Affiche la version de Veritas et des règles

          Sans commande, Veritas affiche un menu.
        """;

    [GeneratedRegex("^[A-HJ-NP-Z2-9]{8}$")]
    private static partial Regex PinRegex();

    private static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Console.Title = "Veritas";
        bool pause = !args.Contains("--no-pause");
        int code;
        try
        {
            code = await DispatchAsync(args.Where(a => a != "--no-pause").ToArray());
        }
        catch (UsageException e)
        {
            Ui.Error(e.Message);
            Ui.Line(Usage);
            code = 2;
        }
        catch (Exception e)
        {
            Ui.Error($"Erreur inattendue : {e.Message}");
            string? log = Crash.Save(e);
            if (log is not null) Ui.Line($"  Détails enregistrés dans {log} : envoie ce fichier au développeur.");
            code = 1;
        }
        // Veritas runs elevated, often in its own console window: keep it open to read the result.
        if (pause) Ui.Pause();
        return code;
    }

    private static async Task<int> DispatchAsync(string[] args)
    {
        if (args.Any(a => a is "-h" or "--help" or "/?"))
        {
            Ui.Line(Usage);
            return 0;
        }
        string command = args.Length > 0 && !args[0].StartsWith('-') ? args[0].ToLowerInvariant() : "";
        var options = ParseOptions(args.Skip(command.Length > 0 ? 1 : 0).ToArray());

        switch (command)
        {
            case "help":
                Ui.Line(Usage);
                return 0;
            case "version":
                Ui.Line($"Veritas {Version} · règles {Rules.Load(new()).Version}");
                return 0;
            case "update":
                Ui.Banner();
                return await UpdateRulesAsync() ? 0 : 1;
        }

        Ui.Banner();
        if (!Forensics.IsAdministrator())
        {
            Ui.Error("Lance Veritas en administrateur (clic droit → Exécuter en tant qu'administrateur).");
            return 3;
        }

        if (command == "")
        {
            command = Ui.Menu("Que veux-tu faire ?", new[]
            {
                ("scan", "Scanner ce PC (rapport sur ce PC, rien n'est envoyé)"),
                ("check", "Check demandé par un staff (j'ai un PIN)"),
                ("update", "Mettre à jour les règles de détection"),
            });
            if (command == "update") return await UpdateRulesAsync() ? 0 : 1;
        }

        return command switch
        {
            "scan" => await LocalScanAsync(options),
            "check" => await PanelCheckAsync(options),
            _ => throw new UsageException($"Commande inconnue : {command}"),
        };
    }

    // ------------------------------------------------------------------ veritas scan

    private static async Task<int> LocalScanAsync(Dictionary<string, string?> options)
    {
        if (!options.ContainsKey("--no-update"))
        {
            Ui.Step("Recherche de nouvelles règles… ");
            var (updated, message) = await Rules.UpdateAsync(TimeSpan.FromSeconds(5));
            if (updated) Ui.Ok(message); else Ui.Line(message);
        }

        var errors = new List<string>();
        var rules = Rules.Load(errors);
        Ui.Line($"  Règles de détection : version {rules.Version}\n");

        bool deep = !options.ContainsKey("--rapide");
        Ui.Line(deep ? "  Scan approfondi : tous les disques et tous les processus (plusieurs minutes).\n"
                     : "  Scan rapide (quelques secondes). Lance « veritas scan » sans --rapide pour l'analyse complète.\n");
        var report = new ScanEngine(Rules.Merge(rules, null), rules, "scan", deep).Run();
        report.Errors.InsertRange(0, errors);

        string path = HtmlReport.Save(report, options.GetValueOrDefault("--out"));
        Ui.Line();
        Ui.Verdict(report);
        Ui.Line($"\n  Rapport : {path}");
        if (!options.ContainsKey("--no-open")) HtmlReport.Open(path);
        return report.Verdict is "detected" or "suspect" ? 10 : 0;
    }

    private static async Task<bool> UpdateRulesAsync()
    {
        Ui.Step("Mise à jour des règles… ");
        var (updated, message) = await Rules.UpdateAsync(TimeSpan.FromSeconds(20));
        if (updated) Ui.Ok(message); else Ui.Warn(message);
        return updated;
    }

    // ------------------------------------------------------------------ veritas check

    private static async Task<int> PanelCheckAsync(Dictionary<string, string?> options)
    {
        string panelText = options.GetValueOrDefault("--panel") ?? EmbeddedPanelUrl();
        if (!Uri.TryCreate(panelText, UriKind.Absolute, out var panel) || (panel.Scheme != "https" && panel.Scheme != "http"))
        {
            Ui.Error($"Adresse du panel invalide : {panelText}");
            return 2;
        }
        if (panel.Scheme == "http" && !panel.IsLoopback)
            Ui.Warn("Le panel n'est pas en HTTPS : le rapport transite en clair.");

        if (!Ui.AskConsent())
        {
            Ui.Line("  Check refusé. Rien n'a été analysé ni envoyé.");
            return 4;
        }

        using var client = new PanelClient(panel);
        string pin = "";
        ScanConfig? panelConfig = null;
        string? pinArg = options.GetValueOrDefault("--pin");
        for (int attempt = 0; attempt < 3 && panelConfig is null; attempt++)
        {
            pin = NormalizePin(attempt == 0 && pinArg is not null ? pinArg : Ui.Ask("PIN donné par le staff"));
            if (!PinRegex().IsMatch(pin))
            {
                Ui.Warn("Un PIN fait 8 caractères (lettres et chiffres).");
                continue;
            }
            try { panelConfig = await client.GetConfigAsync(pin); }
            catch (PanelException e) { Ui.Warn(e.Message); }
        }
        if (panelConfig is null)
        {
            Ui.Error("Impossible de démarrer le check.");
            return 5;
        }

        var errors = new List<string>();
        var rules = Rules.Load(errors);
        Ui.Line();
        var report = new ScanEngine(Rules.Merge(rules, panelConfig), rules, "check", !options.ContainsKey("--rapide")).Run();
        report.Errors.InsertRange(0, errors);
        report.Verdict = null; // the panel decides

        if (options.GetValueOrDefault("--save") is { } savePath)
        {
            await File.WriteAllTextAsync(savePath, JsonSerializer.Serialize(report, Json.Report));
            Ui.Line($"  Copie locale : {Path.GetFullPath(savePath)}");
        }

        Ui.Step("Envoi du rapport au staff… ");
        if (await client.SendReportAsync(pin, report, Ui.Warn))
        {
            Ui.Ok();
            Ui.Success($"Check terminé en {report.DurationMs / 1000.0:0.0} s. Le staff a reçu le rapport, tu peux fermer.");
            return 0;
        }

        string fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), $"veritas-{pin}.json");
        await File.WriteAllTextAsync(fallback, JsonSerializer.Serialize(report, Json.Report));
        Ui.Error($"Le rapport n'a pas pu être envoyé. Il est enregistré ici : {fallback}");
        return 6;
    }

    // ------------------------------------------------------------------ helpers

    private static Dictionary<string, string?> ParseOptions(string[] args)
    {
        var flags = new HashSet<string> { "--no-open", "--no-update", "--rapide" };
        var valued = new HashSet<string> { "--out", "--panel", "--pin", "--save" };
        var result = new Dictionary<string, string?>();
        for (int i = 0; i < args.Length; i++)
        {
            if (flags.Contains(args[i])) result[args[i]] = null;
            else if (valued.Contains(args[i]))
            {
                if (i + 1 >= args.Length) throw new UsageException($"{args[i]} attend une valeur");
                result[args[i]] = args[++i];
            }
            else throw new UsageException($"Option inconnue : {args[i]}");
        }
        return result;
    }

    private static string NormalizePin(string raw) =>
        new string(raw.Where(char.IsLetterOrDigit).ToArray()).ToUpperInvariant();

    private static string EmbeddedPanelUrl() =>
        typeof(Program).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "PanelUrl")?.Value ?? "http://127.0.0.1:8000";
}

/// <summary>Bad command line: show the usage. Any other exception is a bug and is logged, not hidden behind the usage.</summary>
internal sealed class UsageException(string message) : Exception(message);

internal static class Crash
{
    /// <summary>"ArgumentOutOfRangeException: … (at DeepScan.Memory)": enough to find the bug from a report.</summary>
    public static string Describe(Exception e)
    {
        static string Clean(string l)
        {
            l = l.Trim();
            if (l.StartsWith("at ")) l = l[3..];
            l = l.Replace("Veritas.Scanner.", "");
            int paren = l.IndexOf('(');
            return paren > 0 ? l[..paren] : l;
        }
        var lines = (e.StackTrace ?? "").Split('\n').Where(l => l.Trim().Length > 0).ToList();
        string? top = lines.Count > 0 ? Clean(lines[0]) : null;
        string? ours = lines.Where(l => l.Contains("Veritas.Scanner", StringComparison.Ordinal)).Select(Clean).FirstOrDefault();
        string where = top is null ? "" : ours is null || ours == top ? $" (dans {top})" : $" (dans {top}, appelé par {ours})";
        return $"{e.GetType().Name}: {e.Message}{where}";
    }

    public static string? Save(Exception e)
    {
        try
        {
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "Veritas");
            Directory.CreateDirectory(dir);
            string file = Path.Combine(dir, $"veritas-erreur-{DateTime.Now:yyyyMMdd-HHmmss}.txt");
            File.WriteAllText(file, $"Veritas {Program.Version}\n{e}");
            return file;
        }
        catch { return null; }
    }
}
