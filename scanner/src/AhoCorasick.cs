namespace Veritas.Scanner;

/// <summary>
/// Byte-level Aho-Corasick automaton compiled to a full DFA.
/// Every pattern is searched in a single pass over the data (one table lookup per byte),
/// whatever the number of patterns. ASCII letters are matched case-insensitively.
/// The state returned by <see cref="Scan"/> can be passed back in to continue across chunk
/// boundaries, so a string split between two reads is still found.
/// </summary>
internal sealed class AhoCorasick
{
    public delegate void MatchHandler(int patternId, int endIndex);

    private static readonly byte[] Fold = BuildFoldTable();

    private readonly int[] _delta;      // (state << 8) | byte  ->  next state
    private readonly int[]?[] _outputs; // state -> ids of the patterns ending in this state
    private readonly int[] _lengths;

    public int StateCount => _outputs.Length;
    public int PatternLength(int id) => _lengths[id];

    public AhoCorasick(IReadOnlyList<byte[]> patterns)
    {
        _lengths = patterns.Select(p => p.Length).ToArray();

        // 1. Trie
        var next = new List<int[]> { NewRow() };
        var outputs = new List<List<int>?> { null };
        for (int id = 0; id < patterns.Count; id++)
        {
            if (patterns[id].Length == 0) continue;
            int state = 0;
            foreach (byte raw in patterns[id])
            {
                byte c = Fold[raw];
                int child = next[state][c];
                if (child < 0)
                {
                    child = next.Count;
                    next[state][c] = child;
                    next.Add(NewRow());
                    outputs.Add(null);
                }
                state = child;
            }
            (outputs[state] ??= new List<int>()).Add(id);
        }

        // 2. Failure links + DFA transitions, breadth first
        int n = next.Count;
        _delta = new int[n * 256];
        var fail = new int[n];
        var queue = new Queue<int>();
        for (int c = 0; c < 256; c++)
        {
            int child = next[0][c];
            if (child < 0) continue;
            _delta[c] = child;
            queue.Enqueue(child);
        }
        while (queue.Count > 0)
        {
            int s = queue.Dequeue();
            int f = fail[s];
            if (outputs[f] is { } inherited) (outputs[s] ??= new List<int>()).AddRange(inherited);
            int row = s << 8, failRow = f << 8;
            for (int c = 0; c < 256; c++)
            {
                int child = next[s][c];
                if (child < 0)
                {
                    _delta[row | c] = _delta[failRow | c];
                }
                else
                {
                    _delta[row | c] = child;
                    fail[child] = _delta[failRow | c];
                    queue.Enqueue(child);
                }
            }
        }

        _outputs = outputs.Select(o => o?.Distinct().ToArray()).ToArray();
    }

    public int Scan(ReadOnlySpan<byte> data, int state, MatchHandler onMatch)
    {
        int[] delta = _delta;
        int[]?[] outputs = _outputs;
        byte[] fold = Fold;
        for (int i = 0; i < data.Length; i++)
        {
            state = delta[(state << 8) | fold[data[i]]];
            int[]? hits = outputs[state];
            if (hits is null) continue;
            foreach (int id in hits) onMatch(id, i);
        }
        return state;
    }

    private static int[] NewRow()
    {
        var row = new int[256];
        Array.Fill(row, -1);
        return row;
    }

    private static byte[] BuildFoldTable()
    {
        var t = new byte[256];
        for (int i = 0; i < 256; i++) t[i] = (byte)(i is >= 'A' and <= 'Z' ? i + 32 : i);
        return t;
    }
}
