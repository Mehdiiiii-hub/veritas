namespace Veritas.Scanner;

/// <summary>Console output for the player.</summary>
internal static class Ui
{
    private static readonly object Gate = new();

    public static void Banner()
    {
        Console.Clear();
        Write(ConsoleColor.Magenta, """

              ██╗   ██╗███████╗██████╗ ██╗████████╗ █████╗ ███████╗
              ██║   ██║██╔════╝██╔══██╗██║╚══██╔══╝██╔══██╗██╔════╝
              ██║   ██║█████╗  ██████╔╝██║   ██║   ███████║███████╗
              ╚██╗ ██╔╝██╔══╝  ██╔══██╗██║   ██║   ██╔══██║╚════██║
               ╚████╔╝ ███████╗██║  ██║██║   ██║   ██║  ██║███████║
                ╚═══╝  ╚══════╝╚═╝  ╚═╝╚═╝   ╚═╝   ╚═╝  ╚═╝╚══════╝
            """);
        Write(ConsoleColor.DarkGray, $"\n              Anti-cheat PC check  ·  v{Program.Version}\n\n");
    }

    /// <summary>Explains what is collected and asks for explicit consent. Nothing runs before a yes.</summary>
    public static bool AskConsent()
    {
        Write(ConsoleColor.White, "  Ce programme va analyser ton PC à la demande du staff, pendant le screenshare.\n\n");
        Write(ConsoleColor.Gray,
            "  Ce qui est lu sur ton PC :\n" +
            "    • la mémoire de quelques services Windows (DPS, PcaSvc…) et processus,\n" +
            "      uniquement pour y chercher des traces de logiciels de triche connus ;\n" +
            "    • l'empreinte SHA-1 des exécutables récemment lancés ou téléchargés ;\n" +
            "    • l'historique d'exécution Windows (BAM, Prefetch, UserAssist, journal NTFS),\n" +
            "      les clés USB déjà branchées, les pilotes et les applications installées ;\n" +
            "    • dans l'historique PowerShell / Win+R et le cache DNS, UNIQUEMENT les commandes\n" +
            "      de contournement et les sites de cheats connus (le reste n'est pas gardé) ;\n" +
            "    • des infos système (nom du PC, utilisateur, version de Windows).\n\n" +
            "  Ce qui n'est PAS lu : le contenu de tes fichiers personnels, mots de passe, historique\n" +
            "  du navigateur, messages. Rien n'est modifié ni installé.\n" +
            "  Le rapport est envoyé uniquement au panel du staff de ce serveur.\n\n");
        Write(ConsoleColor.Yellow, "  Tu acceptes le check ? (O/N) : ");
        string answer = (Console.ReadLine() ?? "").Trim().ToUpperInvariant();
        Console.WriteLine();
        return answer is "O" or "OUI" or "Y" or "YES";
    }

    /// <summary>Numbered menu; returns the key of the chosen entry.</summary>
    public static string Menu(string title, (string Key, string Label)[] entries)
    {
        Write(ConsoleColor.White, $"  {title}\n\n");
        for (int i = 0; i < entries.Length; i++)
            Write(ConsoleColor.Gray, $"    [{i + 1}] {entries[i].Label}\n");
        while (true)
        {
            string answer = Ask("\n  Ton choix").Trim();
            if (int.TryParse(answer, out int n) && n >= 1 && n <= entries.Length)
            {
                Console.WriteLine();
                return entries[n - 1].Key;
            }
        }
    }

    public static void Verdict(ScanReport report)
    {
        var (text, color) = report.Verdict switch
        {
            "detected" => ("DÉTECTÉ : signature de cheat connue trouvée", ConsoleColor.Red),
            "suspect" => ("SUSPECT : traces graves à vérifier dans le rapport", ConsoleColor.Red),
            "incomplete" => ("INCOMPLET : une partie de l'analyse n'a pas abouti", ConsoleColor.Yellow),
            _ => ("CLEAN : aucune signature ni trace grave", ConsoleColor.Green),
        };
        Write(color, $"  ■ {text}\n");
        int high = report.Findings.Count(f => f.Severity == "high");
        int medium = report.Findings.Count(f => f.Severity == "medium");
        Write(ConsoleColor.Gray, $"    {report.Detections.Count} signature(s), {high} alerte(s) élevée(s), {medium} moyenne(s), en {report.DurationMs / 1000.0:0.0} s\n");
    }

    public static string Ask(string prompt)
    {
        Write(ConsoleColor.Yellow, prompt.StartsWith('\n') ? $"{prompt} : " : $"  {prompt} : ");
        return Console.ReadLine() ?? "";
    }

    public static void Step(string text) => Write(ConsoleColor.Gray, $"  ›  {text}");
    public static void Ok(string detail = "") => Write(ConsoleColor.Green, $"  OK {detail}\n");
    public static void Warn(string text) => Write(ConsoleColor.Yellow, $"  !  {text}\n");
    public static void Error(string text) => Write(ConsoleColor.Red, $"\n  ✖  {text}\n");
    public static void Success(string text) => Write(ConsoleColor.Green, $"\n  ✔  {text}\n");
    public static void Line(string text = "") => Write(ConsoleColor.Gray, text + "\n");

    public static void Progress(string label, int done, int total)
    {
        lock (Gate)
        {
            if (done != total && done % 25 != 0) return;
            Console.Write($"\r  ›  {label} {done}/{total}   ");
            if (done == total) Console.WriteLine();
        }
    }

    /// <summary>Rewrites the current console line (live progress). An empty text clears it.</summary>
    public static void Status(string text)
    {
        lock (Gate)
        {
            int width = 100;
            try { width = Math.Max(40, Console.WindowWidth - 1); } catch { /* no console */ }
            string line = text.Length == 0 ? "" : "  ›  " + text;
            if (line.Length > width) line = line[..width];
            Console.Write("\r" + line.PadRight(width) + "\r");
        }
    }

    public static void Pause()
    {
        Write(ConsoleColor.DarkGray, "\n  Appuie sur une touche pour fermer…");
        try { Console.ReadKey(true); } catch (InvalidOperationException) { /* no console attached */ }
    }

    private static void Write(ConsoleColor color, string text)
    {
        lock (Gate)
        {
            var previous = Console.ForegroundColor;
            Console.ForegroundColor = color;
            Console.Write(text);
            Console.ForegroundColor = previous;
        }
    }
}
