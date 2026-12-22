using System.Text;

namespace Veritas.Scanner;

/// <summary>
/// Searches the memory of a process for a set of strings, in both ASCII/UTF-8 and UTF-16LE,
/// with one Aho-Corasick pass. For each hit it also keeps the surrounding text (usually the
/// full path or the DPS entry), so the staff can see where the string came from.
/// </summary>
internal sealed class MemoryScanner
{
    /// <summary>Shorter strings would match random bytes everywhere.</summary>
    public const int MinStringLength = 4;
    private const int MaxContexts = 5;

    private readonly IReadOnlyList<DetectionString> _strings;
    private readonly AhoCorasick _automaton;
    private readonly (int StringIndex, bool Utf16)[] _patterns;
    private readonly byte[] _buffer = GC.AllocateUninitializedArray<byte>(ProcessMemory.ChunkSize);

    public MemoryScanner(IReadOnlyList<DetectionString> strings)
    {
        _strings = strings;
        var bytes = new List<byte[]>();
        var refs = new List<(int, bool)>();
        for (int i = 0; i < strings.Count; i++)
        {
            string v = strings[i].Value;
            if (v.Length < MinStringLength) continue;
            bytes.Add(Encoding.UTF8.GetBytes(v)); refs.Add((i, false));
            bytes.Add(Encoding.Unicode.GetBytes(v)); refs.Add((i, true));
        }
        _patterns = refs.ToArray();
        _automaton = new AhoCorasick(bytes);
    }

    public bool HasPatterns => _patterns.Length > 0;

    private sealed class Hit
    {
        public int Count;
        public nint First;
        public readonly HashSet<string> Encodings = new();
        public readonly List<string> Contexts = new();
    }

    public (ProcessScan Scan, List<Detection> Detections) Scan(int pid, string name, string kind)
    {
        var scan = new ProcessScan { Name = name, Kind = kind, Pid = pid };
        var detections = new List<Detection>();
        using var handle = ProcessMemory.Open(pid, scan);
        if (handle is null) return (scan, detections);

        var hits = new Dictionary<int, Hit>();
        nint chunkBase = 0;
        int chunkLength = 0;
        int state = 0;

        void OnMatch(int patternId, int endIndex)
        {
            var (stringIndex, utf16) = _patterns[patternId];
            int length = _automaton.PatternLength(patternId);
            int start = endIndex - length + 1; // negative when the match began in the previous chunk
            if (!hits.TryGetValue(stringIndex, out var hit))
            {
                hit = new Hit { First = chunkBase + start };
                hits[stringIndex] = hit;
            }
            hit.Count++;
            hit.Encodings.Add(utf16 ? "utf16" : "ascii");
            if (start >= 0 && start + length <= chunkLength && hit.Contexts.Count < MaxContexts)
            {
                string context = ExtractContext(new ReadOnlySpan<byte>(_buffer, 0, chunkLength), start, length, utf16);
                if (!hit.Contexts.Contains(context, StringComparer.OrdinalIgnoreCase)) hit.Contexts.Add(context);
            }
        }

        int badChunks = 0;
        ProcessMemory.Walk(handle, _buffer, scan, (address, length, contiguous) =>
        {
            if (!contiguous) state = 0; // a string cannot continue across a gap
            chunkBase = address;
            chunkLength = Math.Clamp(length, 0, _buffer.Length);
            try { state = _automaton.Scan(new ReadOnlySpan<byte>(_buffer, 0, chunkLength), state, OnMatch); }
            catch (Exception e)
            {
                // One odd region must not cost the whole process: skip it, keep the first error for the report.
                state = 0;
                if (badChunks++ == 0) scan.Error = $"zone 0x{address:X} ignorée : {Crash.Describe(e)}";
            }
        });

        foreach (var (stringIndex, hit) in hits)
        {
            var s = _strings[stringIndex];
            detections.Add(new Detection
            {
                Type = "memory",
                Process = name,
                Kind = kind,
                Pid = pid,
                StringId = s.Id,
                Value = s.Value,
                Client = s.Client,
                Encoding = string.Join("+", hit.Encodings.Order()),
                Address = $"0x{hit.First:X}",
                Hits = hit.Count,
                Contexts = hit.Contexts,
            });
        }
        return (scan, detections);
    }

    /// <summary>The run of readable characters around a match, e.g. the full path that contains it.</summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    public static string ExtractContext(ReadOnlySpan<byte> buffer, int start, int length, bool utf16)
    {
        const int Margin = 520;
        int from = Math.Max(0, start - Margin);
        if (utf16 && ((start - from) & 1) != 0) from++;
        int to = Math.Min(buffer.Length, start + length + Margin);
        if (utf16 && ((to - from) & 1) != 0) to--;

        string text = utf16 ? Encoding.Unicode.GetString(buffer[from..to]) : Encoding.Latin1.GetString(buffer[from..to]);
        int pos = utf16 ? (start - from) / 2 : start - from;
        int len = utf16 ? length / 2 : length;
        int left = pos, right = Math.Min(text.Length, pos + len);
        while (left > 0 && pos - left < 240 && IsText(text[left - 1])) left--;
        while (right < text.Length && right - pos < 240 && IsText(text[right])) right++;
        return text[left..right].Trim();
    }

    private static bool IsText(char c) => c >= 0x20 && c != 0x7F && c < 0x2000;
}
