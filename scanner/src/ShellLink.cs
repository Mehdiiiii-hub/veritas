using System.Text;

namespace Veritas.Scanner;

/// <summary>
/// Reads the target of a Windows shortcut (.lnk, MS-SHLLINK). Cheats are often started from a desktop shortcut
/// named like a harmless tool ("WiseMemoryOptimizer.lnk"): Windows only records the shortcut, the real program is its target.
/// </summary>
internal static class ShellLink
{
    public sealed record Link(string? Target, string? Arguments, string? WorkingDir);

    public static Link? Read(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length > 1 << 20) return null;
            return Parse(File.ReadAllBytes(path));
        }
        catch { return null; }
    }

    public static Link? Parse(byte[] d)
    {
        if (d.Length < 0x4C || BitConverter.ToUInt32(d, 0) != 0x4C) return null;
        uint flags = BitConverter.ToUInt32(d, 0x14);
        bool unicode = (flags & 0x80) != 0;
        int pos = 0x4C;

        if ((flags & 0x1) != 0) // LinkTargetIDList
        {
            if (pos + 2 > d.Length) return null;
            pos += 2 + BitConverter.ToUInt16(d, pos);
        }

        string? target = null;
        if ((flags & 0x2) != 0 && pos + 0x1C <= d.Length) // LinkInfo
        {
            int start = pos;
            int size = BitConverter.ToInt32(d, start);
            int headerSize = BitConverter.ToInt32(d, start + 4);
            uint infoFlags = BitConverter.ToUInt32(d, start + 8);
            int localBase = BitConverter.ToInt32(d, start + 0x10);
            int suffix = BitConverter.ToInt32(d, start + 0x18);
            if ((infoFlags & 0x1) != 0)
            {
                string? basePath = null, suffixText = null;
                if (headerSize >= 0x24 && start + 0x20 <= d.Length)
                {
                    int localBaseUnicode = BitConverter.ToInt32(d, start + 0x1C);
                    if (localBaseUnicode > 0) basePath = UnicodeZ(d, start + localBaseUnicode);
                    if (headerSize >= 0x24 && start + 0x24 <= d.Length)
                    {
                        int suffixUnicode = BitConverter.ToInt32(d, start + 0x20);
                        if (suffixUnicode > 0) suffixText = UnicodeZ(d, start + suffixUnicode);
                    }
                }
                basePath ??= localBase > 0 ? AnsiZ(d, start + localBase) : null;
                suffixText ??= suffix > 0 ? AnsiZ(d, start + suffix) : null;
                if (!string.IsNullOrEmpty(basePath)) target = basePath + (suffixText ?? "");
            }
            if (size <= 0) return new Link(target, null, null);
            pos = start + size;
        }

        // StringData: NAME, RELATIVE_PATH, WORKING_DIR, COMMAND_LINE_ARGUMENTS, ICON_LOCATION (each present if its flag is set).
        string? relative = null, workingDir = null, arguments = null;
        foreach (uint bit in new uint[] { 0x4, 0x8, 0x10, 0x20, 0x40 })
        {
            if ((flags & bit) == 0) continue;
            if (pos + 2 > d.Length) break;
            int count = BitConverter.ToUInt16(d, pos);
            pos += 2;
            int bytes = unicode ? count * 2 : count;
            if (pos + bytes > d.Length) break;
            string value = unicode ? Encoding.Unicode.GetString(d, pos, bytes) : Encoding.Latin1.GetString(d, pos, bytes);
            pos += bytes;
            if (bit == 0x8) relative = value;
            else if (bit == 0x10) workingDir = value;
            else if (bit == 0x20) arguments = value;
        }
        if (target is null && relative is not null)
        {
            if (relative.Length > 2 && relative[1] == ':') target = relative;
            else if (workingDir is not null)
                target = workingDir.TrimEnd('\\') + "\\" + relative[(relative.LastIndexOf('\\') + 1)..];
        }
        return new Link(target, string.IsNullOrWhiteSpace(arguments) ? null : arguments, workingDir);
    }

    private static string? AnsiZ(byte[] d, int at)
    {
        if (at <= 0 || at >= d.Length) return null;
        int end = Array.IndexOf(d, (byte)0, at);
        return Encoding.Latin1.GetString(d, at, (end < 0 ? d.Length : end) - at);
    }

    private static string? UnicodeZ(byte[] d, int at)
    {
        if (at <= 0 || at >= d.Length) return null;
        int end = at;
        while (end + 1 < d.Length && (d[end] != 0 || d[end + 1] != 0)) end += 2;
        return Encoding.Unicode.GetString(d, at, end - at);
    }
}
