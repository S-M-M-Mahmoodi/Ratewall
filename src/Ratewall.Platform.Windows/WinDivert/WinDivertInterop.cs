using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace Ratewall.Platform.Windows.WinDivert;

public enum WinDivertLayer : byte
{
    Network = 0,
    NetworkForward = 1,
    Flow = 2,
    Socket = 3,
    Reflect = 4
}

public enum WinDivertEvent : byte
{
    NetworkPacket = 0,
    FlowEstablished = 1,
    FlowDeleted = 2,
    SocketBind = 3,
    SocketConnect = 4,
    SocketListen = 5,
    SocketAccept = 6,
    SocketClose = 7
}

[Flags]
public enum WinDivertFlags : ulong
{
    None = 0,
    Sniff = 0x0001,
    Drop = 0x0002,
    RecvOnly = 0x0004,
    SendOnly = 0x0008,
    NoInstall = 0x0010,
    Fragments = 0x0020
}

public enum WinDivertShutdownHow : int
{
    Recv = 0x1,
    Send = 0x2,
    Both = 0x3
}

[StructLayout(LayoutKind.Sequential)]
public struct WinDivertDataNetwork
{
    public uint IfIdx;
    public uint SubIfIdx;
}

/// <summary>
/// Shared binary layout for WINDIVERT_DATA_FLOW and WINDIVERT_DATA_SOCKET in WinDivert 2.2 (offset 16..80).
/// Ports and IP words are in host byte order.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public unsafe struct WinDivertDataFlow
{
    public ulong EndpointId;
    public ulong ParentEndpointId;
    public uint ProcessId;
    public fixed uint LocalAddr[4];
    public fixed uint RemoteAddr[4];
    public ushort LocalPort;
    public ushort RemotePort;
    public byte Protocol;

    public readonly IPAddress DecodeLocalAddress(bool isIpv6)
    {
        fixed (uint* ptr = LocalAddr)
        {
            return DecodeHostOrderAddr(ptr, isIpv6);
        }
    }

    public readonly IPAddress DecodeRemoteAddress(bool isIpv6)
    {
        fixed (uint* ptr = RemoteAddr)
        {
            return DecodeHostOrderAddr(ptr, isIpv6);
        }
    }

    private static IPAddress DecodeHostOrderAddr(uint* words, bool isIpv6)
    {
        var isIpv4Mapped = words[3] == 0 && words[2] == 0 && (words[1] == 0 || words[1] == 0x0000FFFF);
        if (!isIpv6 || isIpv4Mapped)
        {
            Span<byte> v4 = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(v4, words[0]);
            return new IPAddress(v4);
        }

        Span<byte> v6 = stackalloc byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(v6[0..4], words[3]);
        BinaryPrimitives.WriteUInt32BigEndian(v6[4..8], words[2]);
        BinaryPrimitives.WriteUInt32BigEndian(v6[8..12], words[1]);
        BinaryPrimitives.WriteUInt32BigEndian(v6[12..16], words[0]);
        return new IPAddress(v6);
    }
}

/// <summary>
/// Exact 80-byte WINDIVERT_ADDRESS layout matching official WinDivert 2.2 windivert.h on x64.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 80)]
public struct WinDivertAddress
{
    [FieldOffset(0)] public long Timestamp;
    [FieldOffset(8)] public byte Layer;
    [FieldOffset(9)] public byte Event;
    [FieldOffset(10)] public byte Flags;
    [FieldOffset(11)] public byte Reserved1;
    [FieldOffset(12)] public uint Reserved2;

    [FieldOffset(16)] public WinDivertDataNetwork Network;
    [FieldOffset(16)] public WinDivertDataFlow Flow;

    public readonly bool Sniffed => (Flags & 0x01) != 0;
    public readonly bool Outbound => (Flags & 0x02) != 0;
    public readonly bool Loopback => (Flags & 0x04) != 0;
    public readonly bool Impostor => (Flags & 0x08) != 0;
    public readonly bool IPv6 => (Flags & 0x10) != 0;
    public readonly bool IPChecksum => (Flags & 0x20) != 0;
    public readonly bool TCPChecksum => (Flags & 0x40) != 0;
    public readonly bool UDPChecksum => (Flags & 0x80) != 0;
}

public static class WinDivertErrorTranslator
{
    public const int ErrorFileNotFound = 2;
    public const int ErrorPathNotFound = 3;
    public const int ErrorAccessDenied = 5;
    public const int ErrorVirusInfected = 225;
    public const int ErrorInvalidImageHash = 577;
    public const int ErrorDriverBlocked = 1275;

    public static string Describe(int win32Error) => win32Error switch
    {
        ErrorAccessDenied =>
            "Access denied (Error 5). Run Ratewall as Administrator and verify Defender/endpoint policy allows WinDivert64.sys.",
        ErrorFileNotFound or ErrorPathNotFound =>
            $"WinDivert driver file not found (Error {win32Error}). Ensure WinDivert64.sys sits beside Ratewall.exe and was not quarantined by Microsoft Defender.",
        ErrorVirusInfected =>
            "WinDivert64.sys was blocked or quarantined by Microsoft Defender / antivirus (Error 225). Staying safely in Monitoring or Windows Firewall mode.",
        ErrorInvalidImageHash =>
            "Windows rejected the driver signature (Error 577). Check Secure Boot / driver policy; Ratewall will stay in safe fallback mode.",
        ErrorDriverBlocked =>
            "Windows HVCI / Vulnerable Driver Blocklist blocked WinDivert64.sys (Error 1275). Staying safely in Monitoring or Windows Firewall mode.",
        _ =>
            $"WinDivert failed with Win32 error {win32Error}. Staying safely in Monitoring or Windows Firewall mode."
    };
}

public interface IWinDivertNativeApi : IDisposable
{
    nint Open(string filter, WinDivertLayer layer, short priority, WinDivertFlags flags, out int lastError);
    bool Recv(nint handle, Span<byte> packetBuffer, out uint readLen, out WinDivertAddress addr, out int lastError);
    bool Send(nint handle, ReadOnlySpan<byte> packet, out uint sendLen, ref WinDivertAddress addr, out int lastError);
    bool Shutdown(nint handle, WinDivertShutdownHow how);
    bool Close(nint handle);
    bool HelperCalcChecksums(Span<byte> packet, ref WinDivertAddress addr, ulong flags = 0);
}

public sealed unsafe class DynamicWinDivertNativeApi : IWinDivertNativeApi
{
    private readonly nint _libraryHandle;
    private readonly nint _kernel32Handle;
    private readonly delegate* unmanaged[Stdcall]<byte*, int, short, ulong, nint> _open;
    private readonly delegate* unmanaged[Stdcall]<nint, void*, uint, uint*, WinDivertAddress*, int> _recv;
    private readonly delegate* unmanaged[Stdcall]<nint, void*, uint, uint*, WinDivertAddress*, int> _send;
    private readonly delegate* unmanaged[Stdcall]<nint, int, int> _shutdown;
    private readonly delegate* unmanaged[Stdcall]<nint, int> _close;
    private readonly delegate* unmanaged[Stdcall]<void*, uint, WinDivertAddress*, ulong, uint> _calcChecksums;
    private readonly delegate* unmanaged[Stdcall]<uint> _getLastError;
    private bool _disposed;

    public static readonly nint InvalidHandleValue = new(-1);

    private DynamicWinDivertNativeApi(
        nint libraryHandle,
        nint kernel32Handle,
        nint openPtr,
        nint recvPtr,
        nint sendPtr,
        nint shutdownPtr,
        nint closePtr,
        nint calcChecksumsPtr,
        nint getLastErrorPtr)
    {
        _libraryHandle = libraryHandle;
        _kernel32Handle = kernel32Handle;
        _open = (delegate* unmanaged[Stdcall]<byte*, int, short, ulong, nint>)openPtr;
        _recv = (delegate* unmanaged[Stdcall]<nint, void*, uint, uint*, WinDivertAddress*, int>)recvPtr;
        _send = (delegate* unmanaged[Stdcall]<nint, void*, uint, uint*, WinDivertAddress*, int>)sendPtr;
        _shutdown = (delegate* unmanaged[Stdcall]<nint, int, int>)shutdownPtr;
        _close = (delegate* unmanaged[Stdcall]<nint, int>)closePtr;
        _calcChecksums = (delegate* unmanaged[Stdcall]<void*, uint, WinDivertAddress*, ulong, uint>)calcChecksumsPtr;
        _getLastError = (delegate* unmanaged[Stdcall]<uint>)getLastErrorPtr;
    }

    public static bool TryLoadFromDirectory(
        string directory,
        out DynamicWinDivertNativeApi? api,
        out string diagnosticError,
        bool skipBinaryVerificationForTesting = false)
    {
        api = null;
        if (!skipBinaryVerificationForTesting)
        {
            // [S-02] Verify official WinDivert 2.2.2-A SHA-256 & Authenticode BEFORE loading DLL.
            var verification = WinDivertBinaryVerifier.VerifyDirectory(directory);
            if (!verification.IsVerified)
            {
                diagnosticError = verification.Message;
                return false;
            }
        }

        var dllPath = Path.Combine(directory, "WinDivert.dll");
        if (!File.Exists(dllPath))
        {
            diagnosticError = $"WinDivert.dll not found in '{directory}'.";
            return false;
        }

        if (!NativeLibrary.TryLoad(dllPath, out var lib))
        {
            diagnosticError =
                $"Failed to load '{dllPath}'. It may be quarantined by Microsoft Defender or missing dependencies.";
            return false;
        }

        if (!NativeLibrary.TryLoad("kernel32.dll", out var k32))
        {
            NativeLibrary.Free(lib);
            diagnosticError = "Failed to resolve kernel32.dll for GetLastError.";
            return false;
        }

        try
        {
            var openPtr = NativeLibrary.GetExport(lib, "WinDivertOpen");
            var recvPtr = NativeLibrary.GetExport(lib, "WinDivertRecv");
            var sendPtr = NativeLibrary.GetExport(lib, "WinDivertSend");
            var shutdownPtr = NativeLibrary.GetExport(lib, "WinDivertShutdown");
            var closePtr = NativeLibrary.GetExport(lib, "WinDivertClose");
            var calcPtr = NativeLibrary.GetExport(lib, "WinDivertHelperCalcChecksums");
            var getLastErrorPtr = NativeLibrary.GetExport(k32, "GetLastError");

            api = new DynamicWinDivertNativeApi(lib, k32, openPtr, recvPtr, sendPtr, shutdownPtr, closePtr, calcPtr, getLastErrorPtr);
            diagnosticError = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            NativeLibrary.Free(k32);
            NativeLibrary.Free(lib);
            diagnosticError = $"WinDivert.dll export mismatch (expected WinDivert 2.2 x64): {ex.Message}";
            return false;
        }
    }

    public nint Open(string filter, WinDivertLayer layer, short priority, WinDivertFlags flags, out int lastError)
    {
        var filterBytes = System.Text.Encoding.ASCII.GetBytes(filter + "\0");
        fixed (byte* ptr = filterBytes)
        {
            var handle = _open(ptr, (int)layer, priority, (ulong)flags);
            // [F-05] Read kernel32!GetLastError directly right after unmanaged function pointer call (Marshal.GetLastWin32Error is stale for delegate*).
            lastError = handle == InvalidHandleValue || handle == nint.Zero ? (int)_getLastError() : 0;
            return handle;
        }
    }

    public bool Recv(nint handle, Span<byte> packetBuffer, out uint readLen, out WinDivertAddress addr, out int lastError)
    {
        uint len = 0;
        var localAddr = default(WinDivertAddress);
        int ok;
        int err = 0;
        fixed (byte* bufPtr = packetBuffer)
        {
            ok = _recv(handle, bufPtr, (uint)packetBuffer.Length, &len, &localAddr);
            if (ok == 0)
            {
                err = (int)_getLastError();
            }
        }

        readLen = len;
        addr = localAddr;
        lastError = err;
        return ok != 0;
    }

    public bool Send(nint handle, ReadOnlySpan<byte> packet, out uint sendLen, ref WinDivertAddress addr, out int lastError)
    {
        uint len = 0;
        int ok;
        int err = 0;
        fixed (byte* bufPtr = packet)
        fixed (WinDivertAddress* addrPtr = &addr)
        {
            ok = _send(handle, bufPtr, (uint)packet.Length, &len, addrPtr);
            if (ok == 0)
            {
                err = (int)_getLastError();
            }
        }

        sendLen = len;
        lastError = err;
        return ok != 0;
    }

    public bool Shutdown(nint handle, WinDivertShutdownHow how) => _shutdown(handle, (int)how) != 0;

    public bool Close(nint handle) => _close(handle) != 0;

    public bool HelperCalcChecksums(Span<byte> packet, ref WinDivertAddress addr, ulong flags = 0)
    {
        fixed (byte* bufPtr = packet)
        fixed (WinDivertAddress* addrPtr = &addr)
        {
            return _calcChecksums(bufPtr, (uint)packet.Length, addrPtr, flags) != 0;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        NativeLibrary.Free(_kernel32Handle);
        NativeLibrary.Free(_libraryHandle);
    }
}
