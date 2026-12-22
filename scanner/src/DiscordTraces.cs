using System.Text;
using System.Text.RegularExpressions;

namespace Veritas.Scanner;

internal sealed class DiscordTrace
{
    /// <summary>download (Zone.Identifier) | cache (Discord cache) | folder (file inside Discord's install)</summary>
    public string Kind { get; set; } = "";
    public string Name { get; set; } = "";
    public string? Url { get; set; }
    public string? Path { get; set; }
    public DateTime? Time { get; set; }
    public bool? Signed { get; set; }
}

/// <summary>
/// Cheats travel and hide through Discord: loaders sent as attachments, downloaded from the Discord CDN,
/// or DLLs dropped next to Discord.exe (proxy DLL) to load with it. Three sources:
///  - the Zone.Identifier stream Windows writes on every downloaded file (HostUrl = cdn.discordapp.com…);
///  - Discord's HTTP cache, which keeps the URL of every attachment opened or downloaded, even deleted ones;
///  - Discord's install folders, where only Discord's own signed files belong.
/// </summary>
internal static partial class DiscordTraces
{
    private static readonly string[] CodeExtensions = { ".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".scr", ".msi", ".vbs", ".asi", ".lua" };
    private static readonly string[] ArchiveExtensions = { ".zip", ".rar", ".7z", ".tar", ".gz" };
    /// <summary>DLL names Windows programs load from their own folder first: the classic proxy-DLL injection.</summary>
    private static readonly string[] ProxyDllNames =
        { "version.dll", "winmm.dll", "winhttp.dll", "wininet.dll", "dinput8.dll", "dxgi.dll", "d3d9.dll", "d3d11.dll", "d3d12.dll",
          "xinput1_3.dll", "xinput1_4.dll", "dwmapi.dll", "uxtheme.dll", "userenv.dll", "iphlpapi.dll", "cryptbase.dll", "dbghelp.dll", "hid.dll" };
    private static readonly string[] DiscordApps = { "Discord", "DiscordCanary", "DiscordPTB", "DiscordDevelopment" };

    [GeneratedRegex(@"https?://(?:cdn\.discordapp\.com|media\.discordapp\.net|cdn\.discord\.com)/(?:attachments|ephemeral-attachments)/\d+/\d+/[A-Za-z0-9._%+\-()\[\]]+", RegexOptions.IgnoreCase)]
    private static partial Regex AttachmentUrl();

    public static bool IsDiscordUrl(string? url) =>
        url is not null && (url.Contains("discordapp.", StringComparison.OrdinalIgnoreCase) || url.Contains("cdn.discord.com", StringComparison.OrdinalIgnoreCase)
                            || url.Contains("discord.com/attachments", StringComparison.OrdinalIgnoreCase));

    /// <summary>Reads HostUrl / ReferrerUrl from a Zone.Identifier stream.</summary>
    public static (string? Host, string? Referrer) ParseZoneIdentifier(string text)
    {
        string? host = null, referrer = null;
        foreach (var raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase)) host = line[8..];
            else if (line.StartsWith("ReferrerUrl=", StringComparison.OrdinalIgnoreCase)) referrer = line[12..];
        }
        return (host, referrer);
    }

    /// <summary>Attachment URLs of programs and archives found in raw cache bytes.</summary>
    public static IEnumerable<string> AttachmentUrls(ReadOnlySpan<byte> data)
    {
        var found = new List<string>();
        foreach (Match m in AttachmentUrl().Matches(Encoding.Latin1.GetString(data)))
        {
            string url = m.Value;
            string ext = System.IO.Path.GetExtension(FileNameOf(url)).ToLowerInvariant();
            if (CodeExtensions.Contains(ext) || ArchiveExtensions.Contains(ext)) found.Add(url);
        }
        return found.Distinct(StringComparer.OrdinalIgnoreCase);
    }

    public static string FileNameOf(string url)
    {
        string path = url.Split('?', '#')[0];
        return Uri.UnescapeDataString(path[(path.LastIndexOf('/') + 1)..]);
    }

    // ------------------------------------------------------------------ collection (Windows)

    public static List<DiscordTrace> Collect(List<string> errors)
    {
        var traces = new List<DiscordTrace>();
        foreach (var profile in UserProfiles())
        {
            try { Downloads(profile, traces); } catch (Exception e) { errors.Add($"Discord (téléchargements) : {e.Message}"); }
            try { Cache(profile, traces); } catch (Exception e) { errors.Add($"Discord (cache) : {e.Message}"); }
            try { InstallFolders(profile, traces); } catch (Exception e) { errors.Add($"Discord (dossiers) : {e.Message}"); }
        }
        return traces;
    }

    private static IEnumerable<string> UserProfiles()
    {
        string users = System.IO.Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ?? @"C:\Users";
        if (!Directory.Exists(users)) yield break;
        foreach (var dir in Directory.EnumerateDirectories(users))
        {
            string name = System.IO.Path.GetFileName(dir);
            if (name is "Public" or "Default" or "Default User" or "All Users") continue;
            yield return dir;
        }
    }

    private static void Downloads(string profile, List<DiscordTrace> traces)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 2, IgnoreInaccessible = true };
        foreach (var folder in new[] { "Downloads", "Desktop", "Documents", @"AppData\Local\Temp" })
        {
            string root = System.IO.Path.Combine(profile, folder);
            if (!Directory.Exists(root)) continue;
            int seen = 0;
            foreach (var file in Directory.EnumerateFiles(root, "*", options))
            {
                if (++seen > 20_000) break;
                string ext = System.IO.Path.GetExtension(file).ToLowerInvariant();
                if (!CodeExtensions.Contains(ext) && !ArchiveExtensions.Contains(ext)) continue;
                string zone;
                try { zone = File.ReadAllText(file + ":Zone.Identifier"); }
                catch { continue; } // no stream: not downloaded, or the mark was removed
                var (host, referrer) = ParseZoneIdentifier(zone);
                if (!IsDiscordUrl(host) && !IsDiscordUrl(referrer)) continue;
                traces.Add(new DiscordTrace
                {
                    Kind = "download", Name = System.IO.Path.GetFileName(file), Url = host ?? referrer, Path = file,
                    Time = File.GetCreationTimeUtc(file),
                    Signed = CodeExtensions.Contains(ext) ? Authenticode.IsSigned(file) : null,
                });
            }
        }
    }

    private static void Cache(string profile, List<DiscordTrace> traces)
    {
        foreach (var app in DiscordApps)
        {
            string cache = System.IO.Path.Combine(profile, "AppData", "Roaming", app.ToLowerInvariant(), "Cache", "Cache_Data");
            if (!Directory.Exists(cache)) continue;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var file in Directory.EnumerateFiles(cache))
            {
                var info = new FileInfo(file);
                if (info.Length == 0 || info.Length > 64L * 1024 * 1024) continue;
                byte[] data;
                try
                {
                    using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    // Cache entries keep the URL near the start; index/data_N files are small enough to read whole.
                    int length = (int)Math.Min(stream.Length, System.IO.Path.GetFileName(file).StartsWith("f_") ? 8192 : stream.Length);
                    data = new byte[length];
                    stream.ReadExactly(data);
                }
                catch (IOException) { continue; }
                foreach (var url in AttachmentUrls(data))
                    if (seen.Add(url.Split('?')[0]))
                        traces.Add(new DiscordTrace { Kind = "cache", Name = FileNameOf(url), Url = url, Time = info.LastWriteTimeUtc });
            }
        }
    }

    private static void InstallFolders(string profile, List<DiscordTrace> traces)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 6, IgnoreInaccessible = true };
        foreach (var app in DiscordApps)
        {
            string root = System.IO.Path.Combine(profile, "AppData", "Local", app);
            if (!Directory.Exists(root)) continue;
            foreach (var file in Directory.EnumerateFiles(root, "*.*", options))
            {
                string name = System.IO.Path.GetFileName(file).ToLowerInvariant();
                bool proxy = ProxyDllNames.Contains(name);
                bool exe = name.EndsWith(".exe");
                if (!proxy && !exe) continue;
                bool signed = Authenticode.IsSigned(file);
                if (signed && !proxy) continue;
                traces.Add(new DiscordTrace { Kind = "folder", Name = System.IO.Path.GetFileName(file), Path = file, Time = File.GetLastWriteTimeUtc(file), Signed = signed });
            }
        }
    }

    // ------------------------------------------------------------------ assessment (pure, tested)

    public static List<Finding> Assess(IEnumerable<DiscordTrace> traces, Func<string, (string Severity, string Keyword)?> keyword)
    {
        var findings = new List<Finding>();
        foreach (var t in traces)
        {
            string ext = System.IO.Path.GetExtension(t.Name).ToLowerInvariant();
            bool code = CodeExtensions.Contains(ext);
            var kw = keyword(t.Name);
            string? sev = null, title = null, detail = null;
            switch (t.Kind)
            {
                case "download":
                    title = code ? "Programme téléchargé depuis Discord" : "Archive téléchargée depuis Discord";
                    sev = kw?.Severity ?? (code ? (t.Signed == true ? "low" : "medium") : "low");
                    detail = "Windows a noté que ce fichier vient de Discord (pièce jointe)."
                             + (code && t.Signed == false ? " Il n'est pas signé." : "")
                             + (kw is { } k1 ? $" Nom proche de « {k1.Keyword} »." : "");
                    break;
                case "cache":
                    title = code ? "Programme reçu ou ouvert sur Discord" : "Archive reçue ou ouverte sur Discord";
                    sev = kw?.Severity ?? (code ? "medium" : "low");
                    detail = "Le cache de Discord garde l'adresse de cette pièce jointe, même si le fichier a été supprimé depuis."
                             + (kw is { } k2 ? $" Nom proche de « {k2.Keyword} »." : "") + " Les loaders circulent souvent ainsi.";
                    break;
                case "folder":
                    bool proxy = ProxyDllNames.Contains(t.Name.ToLowerInvariant());
                    title = proxy ? "DLL de détournement cachée dans le dossier de Discord" : "Programme non signé caché dans le dossier de Discord";
                    sev = proxy ? "high" : "medium";
                    detail = proxy
                        ? $"{t.Name} n'a rien à faire dans Discord : Discord la chargerait au démarrage à la place de celle de Windows (DLL proxy), ce qui fait tourner du code caché dans Discord."
                        : "Discord ne contient que des programmes signés par Discord : celui-ci a été ajouté.";
                    break;
            }
            if (title is null) continue;
            findings.Add(new Finding { Severity = sev!, Category = "Discord", Title = title, Detail = detail, Path = t.Path ?? t.Url, Time = t.Time });
        }
        return findings;
    }
}
