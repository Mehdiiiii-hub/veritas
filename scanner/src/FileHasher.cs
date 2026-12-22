using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;

namespace Veritas.Scanner;

/// <summary>
/// Hashes executables that are on the PC or were run recently, and compares them with
/// the SHA-1 strings from the panel.
/// </summary>
internal static class FileHasher
{
    private const int MaxFiles = 4000;
    private const long MaxFileSize = 256L * 1024 * 1024;
    private static readonly string[] Extensions = { ".exe", ".dll", ".sys" };

    /// <summary>Candidate files with the source that pointed to them (first source wins).</summary>
    public static Dictionary<string, string> CollectCandidates(IEnumerable<BamEntry> bam, List<string> errors)
    {
        var files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        void Add(string? path, string source)
        {
            if (string.IsNullOrWhiteSpace(path) || files.Count >= MaxFiles) return;
            if (!Extensions.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase)) return;
            files.TryAdd(path, source);
        }

        // 1. Programs recorded by BAM (executed recently, even if renamed since).
        foreach (var e in bam) Add(e.Path, "BAM");

        // 2. Running processes.
        foreach (var p in Process.GetProcesses())
        {
            try { Add(Native.ProcessImagePath(p.Id), "Running process"); }
            finally { p.Dispose(); }
        }

        // 3. Executables in the usual download / drop locations.
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var folders = new (string Path, int Depth)[]
        {
            (Path.Combine(profile, "Downloads"), 4),
            (Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), 4),
            (Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), 3),
            (Path.GetTempPath(), 3),
            (Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), 2),
            (Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), 2),
        };
        foreach (var (folder, depth) in folders)
        {
            if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) continue;
            try
            {
                var options = new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    MaxRecursionDepth = depth,
                    IgnoreInaccessible = true,
                    AttributesToSkip = FileAttributes.ReparsePoint,
                };
                foreach (var f in Directory.EnumerateFiles(folder, "*", options))
                {
                    if (files.Count >= MaxFiles) break;
                    Add(f, "User folders");
                }
            }
            catch (Exception e) { errors.Add($"Listing {folder}: {e.Message}"); }
        }
        return files;
    }

    public static (Sha1Summary Summary, List<Detection> Detections) HashAndMatch(
        Dictionary<string, string> candidates,
        IReadOnlyDictionary<string, DetectionString> wanted,
        Action<int, int>? progress = null)
    {
        var summary = new Sha1Summary();
        var detections = new ConcurrentBag<Detection>();
        int hashed = 0, skipped = 0, done = 0;

        Parallel.ForEach(candidates, new ParallelOptions { MaxDegreeOfParallelism = 4 }, pair =>
        {
            var (path, source) = pair;
            try
            {
                var info = new FileInfo(path);
                if (!info.Exists || info.Length > MaxFileSize) { Interlocked.Increment(ref skipped); return; }
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
                string hash = Convert.ToHexString(SHA1.HashData(stream)).ToLowerInvariant();
                Interlocked.Increment(ref hashed);
                if (wanted.TryGetValue(hash, out var s))
                {
                    detections.Add(new Detection
                    {
                        Type = "sha1", StringId = s.Id, Value = s.Value, Client = s.Client, Path = path, Source = source,
                    });
                }
            }
            catch { Interlocked.Increment(ref skipped); } // locked or vanished file
            finally { progress?.Invoke(Interlocked.Increment(ref done), candidates.Count); }
        });

        summary.FilesHashed = hashed;
        summary.FilesSkipped = skipped;
        summary.Sources = candidates.Values.GroupBy(v => v).ToDictionary(g => g.Key, g => g.Count());
        return (summary, detections.ToList());
    }
}
