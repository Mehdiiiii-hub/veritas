using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Veritas.Scanner;

/// <summary>
/// Reads the NTFS change journal (USN) of a volume: every executable created, renamed or deleted
/// over the last days, with its folder. A renamed cheat keeps its original name in the journal,
/// even after the file has been deleted.
/// </summary>
internal static unsafe class UsnJournal
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_ALL = 0x1 | 0x2 | 0x4;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_READ_ATTRIBUTES = 0x80;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private const uint FSCTL_QUERY_USN_JOURNAL = 0x000900f4;
    private const uint FSCTL_READ_USN_JOURNAL = 0x000900bb;

    private const uint REASON_FILE_CREATE = 0x00000100;
    private const uint REASON_FILE_DELETE = 0x00000200;
    private const uint REASON_RENAME_OLD_NAME = 0x00001000;
    private const uint REASON_RENAME_NEW_NAME = 0x00002000;

    private const int BufferSize = 1 << 20;
    public const int MaxEvents = 1500;

    public static readonly string[] ExecutableExtensions = { ".exe", ".dll", ".sys", ".scr", ".jar", ".bat", ".cmd", ".ps1" };

    [StructLayout(LayoutKind.Sequential)]
    private struct USN_JOURNAL_DATA_V0
    {
        public ulong UsnJournalID;
        public long FirstUsn;
        public long NextUsn;
        public long LowestValidUsn;
        public long MaxUsn;
        public ulong MaximumSize;
        public ulong AllocationDelta;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct READ_USN_JOURNAL_DATA_V0
    {
        public long StartUsn;
        public uint ReasonMask;
        public uint ReturnOnlyOnClose;
        public ulong Timeout;
        public ulong BytesToWaitFor;
        public ulong UsnJournalID;
    }

    [StructLayout(LayoutKind.Explicit, Size = 24)]
    private struct FILE_ID_DESCRIPTOR
    {
        [FieldOffset(0)] public uint dwSize;
        [FieldOffset(4)] public int Type; // 0 = FileIdType (64-bit file reference)
        [FieldOffset(8)] public long FileId;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        nint lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, nint hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, void* lpInBuffer, uint nInBufferSize,
        void* lpOutBuffer, uint nOutBufferSize, out uint lpBytesReturned, nint lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle OpenFileById(SafeFileHandle hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId,
        uint dwDesiredAccess, uint dwShareMode, nint lpSecurityAttributes, uint dwFlagsAndAttributes);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, char* lpszFilePath, uint cchFilePath, uint dwFlags);

    public static bool IsExecutable(string name) =>
        ExecutableExtensions.Any(e => name.EndsWith(e, StringComparison.OrdinalIgnoreCase));

    /// <summary>Executable files created, renamed or deleted on <paramref name="drive"/> (e.g. "C:") since <paramref name="since"/>.</summary>
    /// <param name="journalCreated">
    /// Creation date of the journal (its id is a FILETIME). A journal created long after Windows was installed
    /// has been deleted and recreated, e.g. with <c>fsutil usn deletejournal</c>, which wipes this history.
    /// </param>
    public static List<FileEvent> Read(string drive, DateTime since, List<string> errors, out DateTime? journalCreated)
    {
        journalCreated = null;
        var events = new List<FileEvent>();
        using var volume = CreateFileW($@"\\.\{drive}", GENERIC_READ, FILE_SHARE_ALL, 0, OPEN_EXISTING, 0, 0);
        if (volume.IsInvalid)
        {
            errors.Add($"Journal NTFS {drive} : ouverture impossible (Win32 {Marshal.GetLastWin32Error()})");
            return events;
        }

        USN_JOURNAL_DATA_V0 journal;
        if (!DeviceIoControl(volume, FSCTL_QUERY_USN_JOURNAL, null, 0, &journal, (uint)sizeof(USN_JOURNAL_DATA_V0), out _, 0))
        {
            errors.Add($"Journal NTFS {drive} : désactivé ou illisible (Win32 {Marshal.GetLastWin32Error()})");
            return events;
        }

        try
        {
            var created = DateTime.FromFileTimeUtc((long)journal.UsnJournalID);
            if (created.Year >= 2000 && created <= DateTime.UtcNow.AddDays(1)) journalCreated = created;
        }
        catch (ArgumentOutOfRangeException) { /* not a timestamp on this file system */ }

        var request = new READ_USN_JOURNAL_DATA_V0
        {
            StartUsn = journal.FirstUsn,
            ReasonMask = REASON_FILE_CREATE | REASON_FILE_DELETE | REASON_RENAME_OLD_NAME | REASON_RENAME_NEW_NAME,
            ReturnOnlyOnClose = 0,
            UsnJournalID = journal.UsnJournalID,
        };

        var oldNames = new Dictionary<ulong, string>();          // file id -> name before rename
        var seen = new HashSet<(ulong, string)>();               // one event per file and action
        var folders = new Dictionary<ulong, string?>();          // parent id -> resolved folder
        var buffer = GC.AllocateUninitializedArray<byte>(BufferSize, pinned: true);

        fixed (byte* buf = buffer)
        {
            while (request.StartUsn < journal.NextUsn)
            {
                if (!DeviceIoControl(volume, FSCTL_READ_USN_JOURNAL, &request, (uint)sizeof(READ_USN_JOURNAL_DATA_V0),
                        buf, BufferSize, out uint returned, 0))
                {
                    errors.Add($"Journal NTFS {drive} : lecture interrompue (Win32 {Marshal.GetLastWin32Error()})");
                    break;
                }
                if (returned <= 8) break;
                long nextUsn = *(long*)buf;

                for (uint offset = 8; offset + 60 <= returned;)
                {
                    byte* rec = buf + offset;
                    uint length = *(uint*)rec;
                    if (length == 0 || offset + length > returned) break;
                    offset += length;

                    ushort major = *(ushort*)(rec + 4);
                    ulong fileId, parentId;
                    long stamp;
                    uint reason;
                    ushort nameLength, nameOffset;
                    if (major == 2)
                    {
                        fileId = *(ulong*)(rec + 8); parentId = *(ulong*)(rec + 16); stamp = *(long*)(rec + 32);
                        reason = *(uint*)(rec + 40); nameLength = *(ushort*)(rec + 56); nameOffset = *(ushort*)(rec + 58);
                    }
                    else if (major == 3)
                    {
                        // 128-bit file ids: on NTFS the high half is zero, the low half works with OpenFileById.
                        fileId = *(ulong*)(rec + 8); parentId = *(ulong*)(rec + 24); stamp = *(long*)(rec + 48);
                        reason = *(uint*)(rec + 56); nameLength = *(ushort*)(rec + 72); nameOffset = *(ushort*)(rec + 74);
                    }
                    else continue;
                    if (nameOffset + nameLength > length) continue;

                    string name = new string((char*)(rec + nameOffset), 0, nameLength / 2);

                    if ((reason & REASON_RENAME_OLD_NAME) != 0)
                    {
                        oldNames[fileId] = name;
                        continue;
                    }

                    DateTime time;
                    try { time = DateTime.FromFileTimeUtc(stamp); } catch { continue; }

                    if ((reason & REASON_RENAME_NEW_NAME) != 0 && oldNames.Remove(fileId, out var oldName))
                    {
                        if (time < since || oldName.Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
                        if (!IsExecutable(name) && !IsExecutable(oldName)) continue;
                        events.Add(new FileEvent
                        {
                            Time = time, Action = "renamed", Name = name, OldName = oldName,
                            Folder = Folder(volume, parentId, folders), Drive = drive,
                        });
                        continue;
                    }

                    if (time < since || !IsExecutable(name)) continue;
                    string? action = (reason & REASON_FILE_DELETE) != 0 ? "deleted"
                        : (reason & REASON_FILE_CREATE) != 0 ? "created" : null;
                    if (action is null || !seen.Add((fileId, action))) continue;
                    events.Add(new FileEvent
                    {
                        Time = time, Action = action, Name = name,
                        Folder = Folder(volume, parentId, folders), Drive = drive,
                    });
                }

                if (nextUsn <= request.StartUsn) break;
                request.StartUsn = nextUsn;
            }
        }
        return events;
    }

    /// <summary>Full path of a folder from its NTFS id, or null if the folder no longer exists.</summary>
    private static string? Folder(SafeFileHandle volume, ulong id, Dictionary<ulong, string?> cache)
    {
        if (cache.TryGetValue(id, out var cached)) return cached;
        string? path = null;
        var descriptor = new FILE_ID_DESCRIPTOR { dwSize = 24, Type = 0, FileId = (long)id };
        using (var handle = OpenFileById(volume, ref descriptor, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, 0, FILE_FLAG_BACKUP_SEMANTICS))
        {
            if (!handle.IsInvalid)
            {
                char* text = stackalloc char[1024];
                uint n = GetFinalPathNameByHandleW(handle, text, 1024, 0);
                if (n > 0 && n < 1024)
                {
                    path = new string(text, 0, (int)n);
                    if (path.StartsWith(@"\\?\UNC\")) path = @"\\" + path[8..];
                    else if (path.StartsWith(@"\\?\")) path = path[4..];
                }
            }
        }
        cache[id] = path;
        return path;
    }
}
