using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace Veritas.Scanner;

/// <summary>A process that holds a handle to the game, or draws a click-through window over the screen.</summary>
internal sealed record LiveSuspect(int Pid, string Name, string? Path, bool Signed, string What, string Detail);

/// <summary>
/// Cheats running right now, whatever they did to hide their files:
///  - an EXTERNAL cheat reads FiveM's memory, so it must keep a process handle to the game open with read/write rights;
///  - its ESP / menu is drawn in a transparent, click-through, always-on-top window over the game.
/// Uses the system handle table (NtQuerySystemInformation) and the window list.
/// </summary>
internal static unsafe class LiveCheats
{
    private const int SystemExtendedHandleInformation = 64;
    private const uint ProcessVmRead = 0x10, ProcessVmWrite = 0x20, ProcessVmOperation = 0x8;

    [StructLayout(LayoutKind.Sequential)]
    private struct HandleEntry
    {
        public nint Object;
        public nint UniqueProcessId;
        public nint HandleValue;
        public uint GrantedAccess;
        public ushort CreatorBackTraceIndex;
        public ushort ObjectTypeIndex;
        public uint HandleAttributes;
        public uint Reserved;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, void* buffer, int length, out int returnLength);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, nint lParam);
    private delegate bool EnumWindowsProc(nint hwnd, nint lParam);

    [DllImport("user32.dll")] private static extern bool IsWindowVisible(nint hwnd);
    [DllImport("user32.dll")] private static extern nint GetWindowLongPtrW(nint hwnd, int index);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(nint hwnd, out uint pid);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(nint hwnd, out Rect rect);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowTextW(nint hwnd, char* text, int max);

    [StructLayout(LayoutKind.Sequential)] private struct Rect { public int Left, Top, Right, Bottom; }

    /// <summary>Signed programs that legitimately open the game or draw overlays (recorders, overlays, monitors).</summary>
    private static readonly string[] KnownHelpers =
    {
        "csrss", "lsass", "svchost", "system", "wininit", "services", "msmpeng", "mssense", "audiodg", "dwm", "explorer", "taskmgr",
        "fivem", "discord", "steam", "gameoverlayui", "obs64", "obs32", "nvcontainer", "nvidia share", "nvidia overlay", "nvsphelper64",
        "rtss", "msiafterburner", "medal", "gamebar", "xboxgamebar", "gamebarftserver", "overwolf", "shadowplay", "amdrsserv", "radeonsoftware",
        "lghub", "razer", "icue", "streamlabs", "outplayed", "spotify", "searchhost", "textinputhost", "shellexperiencehost", "startmenuexperiencehost",
        "veritas", "processlasso", "processgovernor", "wallpaperengine", "wallpaper32", "wallpaper64",
    };

    public static List<LiveSuspect> Scan(List<string> errors)
    {
        var suspects = new List<LiveSuspect>();
        try { suspects.AddRange(HandlesToGame()); } catch (Exception e) { errors.Add($"Handles vers FiveM : {Crash.Describe(e)}"); }
        try { suspects.AddRange(Overlays()); } catch (Exception e) { errors.Add($"Fenêtres par-dessus le jeu : {Crash.Describe(e)}"); }
        return suspects;
    }

    private static List<LiveSuspect> HandlesToGame()
    {
        var result = new List<LiveSuspect>();
        var games = Process.GetProcesses().Where(p =>
        {
            try { return p.ProcessName.StartsWith("FiveM_", StringComparison.OrdinalIgnoreCase) && p.ProcessName.Contains("GTAProcess", StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }).ToList();
        if (games.Count == 0) return result;

        int self = Environment.ProcessId;
        var ourHandles = new Dictionary<nint, int>(); // our handle value -> game pid
        var opened = new List<Microsoft.Win32.SafeHandles.SafeProcessHandle>();
        foreach (var g in games)
        {
            var h = Native.OpenProcess(0x1000 /* QUERY_LIMITED_INFORMATION */, false, (uint)g.Id);
            if (h.IsInvalid) { h.Dispose(); continue; }
            opened.Add(h);
            ourHandles[h.DangerousGetHandle()] = g.Id;
        }
        try
        {
            if (ourHandles.Count == 0) return result;
            var table = HandleTable();
            var gameObjects = new Dictionary<nint, int>();
            foreach (var e in table)
                if ((int)e.UniqueProcessId == self && ourHandles.TryGetValue(e.HandleValue, out int gamePid))
                    gameObjects[e.Object] = gamePid;

            var gamePids = games.Select(g => g.Id).ToHashSet();
            var seen = new HashSet<int>();
            foreach (var e in table)
            {
                int pid = (int)e.UniqueProcessId;
                if (pid == self || pid <= 4 || gamePids.Contains(pid) || !gameObjects.ContainsKey(e.Object)) continue;
                if ((e.GrantedAccess & (ProcessVmRead | ProcessVmWrite)) == 0) continue;
                if (!seen.Add(pid)) continue;
                var (name, path, signed) = Describe(pid);
                bool write = (e.GrantedAccess & (ProcessVmWrite | ProcessVmOperation)) != 0;
                result.Add(new LiveSuspect(pid, name, path, signed, "handle",
                    $"garde un accès en {(write ? "lecture ET écriture" : "lecture")} à la mémoire de FiveM (droits 0x{e.GrantedAccess:X})"));
            }
        }
        finally
        {
            foreach (var h in opened) h.Dispose();
            foreach (var g in games) g.Dispose();
        }
        return result;
    }

    private static List<HandleEntry> HandleTable()
    {
        int size = 1 << 22;
        for (int attempt = 0; attempt < 6; attempt++)
        {
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                int status = NtQuerySystemInformation(SystemExtendedHandleInformation, (void*)buffer, size, out int needed);
                if (status == unchecked((int)0xC0000004)) { size = Math.Max(size * 2, needed + (1 << 20)); continue; } // INFO_LENGTH_MISMATCH
                if (status != 0) throw new InvalidOperationException($"NtQuerySystemInformation 0x{status:X8}");
                long count = *(long*)buffer;
                var entries = new List<HandleEntry>((int)Math.Min(count, 2_000_000));
                var first = (HandleEntry*)((byte*)buffer + 16);
                for (long i = 0; i < count && (16 + (i + 1) * sizeof(HandleEntry)) <= size; i++) entries.Add(first[i]);
                return entries;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new InvalidOperationException("table des handles trop grande");
    }

    private static List<LiveSuspect> Overlays()
    {
        var result = new List<LiveSuspect>();
        const int GWL_EXSTYLE = -20;
        const long WS_EX_TOPMOST = 0x8, WS_EX_TRANSPARENT = 0x20, WS_EX_LAYERED = 0x80000;
        int self = Environment.ProcessId;
        var found = new List<(int Pid, string Title, int W, int H)>();
        EnumWindows((hwnd, _) =>
        {
            if (!IsWindowVisible(hwnd)) return true;
            long ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            if ((ex & WS_EX_TOPMOST) == 0 || (ex & WS_EX_LAYERED) == 0 || (ex & WS_EX_TRANSPARENT) == 0) return true;
            GetWindowThreadProcessId(hwnd, out uint pid);
            if (pid == self || pid <= 4) return true;
            GetWindowRect(hwnd, out var r);
            int w = r.Right - r.Left, h = r.Bottom - r.Top;
            if (w < 300 || h < 200) return true; // tooltips, small widgets
            char* title = stackalloc char[256];
            int n = GetWindowTextW(hwnd, title, 256);
            found.Add(((int)pid, new string(title, 0, n), w, h));
            return true;
        }, 0);
        foreach (var group in found.GroupBy(f => f.Pid))
        {
            var (name, path, signed) = Describe(group.Key);
            var win = group.First();
            result.Add(new LiveSuspect(group.Key, name, path, signed, "overlay",
                $"affiche une fenêtre transparente, toujours au premier plan et qui laisse passer les clics ({win.W}×{win.H}"
                + (win.Title.Length > 0 ? $", « {win.Title} »" : ", sans titre") + ")"));
        }
        return result;
    }

    private static (string Name, string? Path, bool Signed) Describe(int pid)
    {
        string? path = Native.ProcessImagePath(pid);
        string name;
        try { using var p = Process.GetProcessById(pid); name = p.ProcessName + ".exe"; }
        catch { name = path is null ? $"PID {pid}" : System.IO.Path.GetFileName(path); }
        bool signed = path is not null && Authenticode.IsSigned(path);
        return (name, path, signed);
    }

    // ------------------------------------------------------------------ assessment (pure, tested)

    public static List<Finding> Assess(IEnumerable<LiveSuspect> suspects, Func<string, (string Severity, string Keyword)?> keyword)
    {
        var findings = new List<Finding>();
        foreach (var s in suspects)
        {
            string lower = s.Name.ToLowerInvariant();
            bool helper = KnownHelpers.Any(k => lower.StartsWith(k));
            var kw = keyword(s.Path ?? s.Name);
            string severity;
            if (kw is not null) severity = "high";
            else if (!s.Signed) severity = "high";
            else if (helper) continue;              // signed recorder / overlay / system process
            else severity = s.What == "handle" ? "medium" : "low";

            string title = s.What == "handle" ? $"{s.Name} lit la mémoire de FiveM en ce moment" : $"{s.Name} dessine par-dessus l'écran";
            string why = s.What == "handle"
                ? "Un cheat « external » doit garder ce genre d'accès ouvert pour lire la position des joueurs (ESP, aimbot)."
                : "C'est ainsi qu'un cheat « external » affiche son ESP et son menu par-dessus le jeu.";
            findings.Add(new Finding
            {
                Severity = severity, Category = "Cheat actif",
                Title = title,
                Detail = $"{s.Name} (PID {s.Pid}) {s.Detail}. {why}"
                         + (s.Signed ? "" : " Le programme n'est pas signé.")
                         + (kw is { } k ? $" Nom proche de « {k.Keyword} »." : "")
                         + (helper && !s.Signed ? " Il porte le nom d'un logiciel connu sans en avoir la signature : déguisement probable." : ""),
                Path = s.Path,
            });
        }
        return findings;
    }
}
