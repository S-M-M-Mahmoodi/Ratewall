using System.Runtime.InteropServices;

namespace Ratewall.Platform.Windows.Interop;

internal static unsafe class ProcessWin32Interop
{
    private const string Kernel32 = "kernel32.dll";
    private const string Shell32 = "shell32.dll";
    private const string User32 = "user32.dll";

    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const int ERROR_ACCESS_DENIED = 5;
    public const int ERROR_INVALID_PARAMETER = 87;

    public const uint TH32CS_SNAPPROCESS = 0x00000002;

    public const uint SHGFI_ICON = 0x000000100;
    public const uint SHGFI_SMALLICON = 0x000000001;

    public static readonly nint INVALID_HANDLE_VALUE = new(-1);

    [DllImport(Kernel32, CallingConvention = CallingConvention.StdCall, SetLastError = true, ExactSpelling = true)]
    public static extern nint OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [DllImport(Kernel32, CallingConvention = CallingConvention.StdCall, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(nint hObject);

    [DllImport(Kernel32, CallingConvention = CallingConvention.StdCall, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetProcessTimes(
        nint hProcess,
        out ulong lpCreationTime,
        out ulong lpExitTime,
        out ulong lpKernelTime,
        out ulong lpUserTime);

    [DllImport(Kernel32, CallingConvention = CallingConvention.StdCall, SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryFullProcessImageNameW(
        nint hProcess,
        uint dwFlags,
        char* lpExeName,
        ref uint lpdwSize);

    [DllImport(Kernel32, CallingConvention = CallingConvention.StdCall, SetLastError = true, ExactSpelling = true)]
    public static extern nint CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport(Kernel32, CallingConvention = CallingConvention.StdCall, SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Process32FirstW(nint hSnapshot, ref ProcessEntry32W lppe);

    [DllImport(Kernel32, CallingConvention = CallingConvention.StdCall, SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Process32NextW(nint hSnapshot, ref ProcessEntry32W lppe);

    [DllImport(Shell32, CallingConvention = CallingConvention.StdCall, ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern nint SHGetFileInfoW(
        string pszPath,
        uint dwFileAttributes,
        ref ShFileInfoW psfi,
        uint cbFileInfo,
        uint uFlags);

    [DllImport(User32, CallingConvention = CallingConvention.StdCall, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DestroyIcon(nint hIcon);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct ProcessEntry32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public nuint th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        public fixed char szExeFile[260];
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct ShFileInfoW
    {
        public nint hIcon;
        public int iIcon;
        public uint dwAttributes;
        public fixed char szDisplayName[260];
        public fixed char szTypeName[80];
    }
}
