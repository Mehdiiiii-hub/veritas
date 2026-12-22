using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Veritas.Scanner;

/// <summary>Walks the committed, readable memory of another process, chunk by chunk.</summary>
internal static unsafe class ProcessMemory
{
    public const int ChunkSize = 4 * 1024 * 1024;

    /// <param name="address">Address of the chunk in the target process.</param>
    /// <param name="length">Bytes read into the buffer.</param>
    /// <param name="contiguous">True when the chunk directly follows the previous one (same region, previous read complete).</param>
    public delegate void ChunkHandler(nint address, int length, bool contiguous);

    /// <summary>Opens the process for reading, or records why it could not be opened.</summary>
    public static SafeProcessHandle? Open(int pid, ProcessScan scan)
    {
        var handle = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ, false, (uint)pid);
        if (!handle.IsInvalid) return handle;
        int err = Marshal.GetLastWin32Error();
        handle.Dispose();
        scan.Status = err == Native.ERROR_ACCESS_DENIED ? "access_denied" : "error";
        scan.Error = $"OpenProcess failed (Win32 error {err})";
        return null;
    }

    /// <summary>
    /// Reads every private or mapped committed region (heaps, where traces live; loaded modules are skipped)
    /// into <paramref name="buffer"/> and calls <paramref name="onChunk"/> for each chunk.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining)] // keep it visible in crash reports
    public static void Walk(SafeProcessHandle handle, byte[] buffer, ProcessScan scan, ChunkHandler onChunk)
    {
        var clock = Stopwatch.StartNew();
        nuint mbiSize = (nuint)Marshal.SizeOf<Native.MEMORY_BASIC_INFORMATION>();
        nint address = 0;
        while (Native.VirtualQueryEx(handle, address, out var mbi, mbiSize) != 0)
        {
            nint regionEnd = mbi.BaseAddress + (nint)mbi.RegionSize;
            bool readable = mbi.State == Native.MEM_COMMIT
                && (mbi.Protect & Native.PAGE_READABLE) != 0
                && (mbi.Protect & (Native.PAGE_GUARD | Native.PAGE_NOACCESS)) == 0
                && (mbi.Type == Native.MEM_PRIVATE || mbi.Type == Native.MEM_MAPPED);

            if (readable)
            {
                scan.Regions++;
                bool contiguous = false;
                for (nint p = mbi.BaseAddress; p < regionEnd;)
                {
                    int want = (int)Math.Min((long)(regionEnd - p), Math.Min(ChunkSize, buffer.Length));
                    bool ok;
                    nuint read;
                    fixed (byte* b = buffer)
                        ok = Native.ReadProcessMemory(handle, p, b, (nuint)want, out read);
                    if (read > 0)
                    {
                        onChunk(p, (int)read, contiguous);
                        scan.BytesScanned += (long)read;
                    }
                    contiguous = ok && (int)read == want;
                    if (!contiguous) scan.FailedReads++;
                    p += want;
                }
            }

            if (regionEnd <= address) break; // never loop on the same region
            address = regionEnd;
        }
        scan.DurationMs += clock.ElapsedMilliseconds;
    }
}
