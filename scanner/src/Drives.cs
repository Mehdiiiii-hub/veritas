namespace Veritas.Scanner;

/// <summary>
/// Is a drive letter an external device (USB key, SD card, USB disk, or a drive that is gone)?
/// A second internal SSD/HDD with games on it is not suspicious by itself.
/// </summary>
internal static class Drives
{
    private static readonly Dictionary<char, bool> Cache = new();
    /// <summary>Tests: force the answer for a letter.</summary>
    public static readonly Dictionary<char, bool> Override = new();

    public static bool IsExternal(char letter)
    {
        letter = char.ToUpperInvariant(letter);
        if (Override.TryGetValue(letter, out var forced)) return forced;
        lock (Cache)
        {
            if (Cache.TryGetValue(letter, out var known)) return known;
            bool external;
            try
            {
                var drive = new DriveInfo($"{letter}:\\");
                if (!drive.IsReady) external = true;                          // unplugged or empty card reader
                else if (drive.DriveType is DriveType.Removable or DriveType.Network or DriveType.CDRom) external = true;
                else external = OsInventory.BusType($"{letter}:") is "Usb" or "Sd" or "Mmc" or "Virtual" or "FileBackedVirtual";
            }
            catch { external = true; }
            return Cache[letter] = external;
        }
    }
}
