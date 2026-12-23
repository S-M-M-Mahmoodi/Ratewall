using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Ratewall.Core.Storage;

internal sealed class SafeSqliteDbHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeSqliteDbHandle() : base(ownsHandle: true)
    {
    }

    public SafeSqliteDbHandle(nint existingHandle) : base(ownsHandle: true)
    {
        SetHandle(existingHandle);
    }

    protected override bool ReleaseHandle()
    {
        var rc = WinSqliteInterop.sqlite3_close_v2(handle);
        return rc == WinSqliteInterop.SQLITE_OK;
    }
}

internal sealed class SafeSqliteStmtHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeSqliteStmtHandle(nint existingHandle) : base(ownsHandle: true)
    {
        SetHandle(existingHandle);
    }

    protected override bool ReleaseHandle()
    {
        var rc = WinSqliteInterop.sqlite3_finalize(handle);
        return rc == WinSqliteInterop.SQLITE_OK;
    }
}

internal static class WinSqliteInterop
{
    private const string DllName = "winsqlite3.dll";

    public const int SQLITE_OK = 0;
    public const int SQLITE_CORRUPT = 11;
    public const int SQLITE_FORMAT = 24;
    public const int SQLITE_NOTADB = 26;
    public const int SQLITE_ROW = 100;
    public const int SQLITE_DONE = 101;
    public const int SQLITE_NULL = 5;

    public const int SQLITE_OPEN_READWRITE = 0x00000002;
    public const int SQLITE_OPEN_CREATE = 0x00000004;
    public const int SQLITE_OPEN_FULLMUTEX = 0x00010000;

    public static readonly nint SQLITE_TRANSIENT = new(-1);

    private static volatile bool _nativeVerified;

    /// <summary>
    /// [S-03] Explicitly probes Windows' built-in winsqlite3.dll so stripped Windows editions surface
    /// a clear actionable error instead of an opaque DllNotFoundException.
    /// </summary>
    public static void EnsureWinSqliteAvailable()
    {
        if (_nativeVerified)
        {
            return;
        }

        if (NativeLibrary.TryLoad(DllName, out var handle))
        {
            NativeLibrary.Free(handle);
            _nativeVerified = true;
            return;
        }

        var sysPath = Path.Combine(Environment.SystemDirectory, DllName);
        if (File.Exists(sysPath) && NativeLibrary.TryLoad(sysPath, out handle))
        {
            NativeLibrary.Free(handle);
            _nativeVerified = true;
            return;
        }

        throw new InvalidOperationException(
            $"Windows built-in '{DllName}' was not found or could not be loaded (checked PATH and '{sysPath}'). " +
            "Ratewall requires Windows 10/11's inbox winsqlite3.dll for zero-dependency offline SQLite storage.");
    }

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_open_v2(byte[] filenameUtf8, out nint ppDb, int flags, nint zVfs);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_close(nint db);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_close_v2(nint db);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_exec(SafeSqliteDbHandle db, byte[] sqlUtf8, nint callback, nint callbackArg, out nint errmsg);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern void sqlite3_free(nint ptr);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern nint sqlite3_errmsg(nint db);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_busy_timeout(SafeSqliteDbHandle db, int ms);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_prepare_v2(SafeSqliteDbHandle db, byte[] zSqlUtf8, int nByte, out nint ppStmt, nint pzTail);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_finalize(nint pStmt);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_step(SafeSqliteStmtHandle pStmt);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_bind_int(SafeSqliteStmtHandle pStmt, int index, int value);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_bind_int64(SafeSqliteStmtHandle pStmt, int index, long value);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_bind_double(SafeSqliteStmtHandle pStmt, int index, double value);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_bind_null(SafeSqliteStmtHandle pStmt, int index);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_bind_text(SafeSqliteStmtHandle pStmt, int index, byte[] textUtf8, int nBytes, nint destructor);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_column_type(SafeSqliteStmtHandle pStmt, int iCol);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_column_int(SafeSqliteStmtHandle pStmt, int iCol);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern long sqlite3_column_int64(SafeSqliteStmtHandle pStmt, int iCol);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern double sqlite3_column_double(SafeSqliteStmtHandle pStmt, int iCol);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern nint sqlite3_column_text(SafeSqliteStmtHandle pStmt, int iCol);

    [DllImport(DllName, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern int sqlite3_column_bytes(SafeSqliteStmtHandle pStmt, int iCol);

    public static byte[] ToNullTerminatedUtf8(string value)
    {
        var byteCount = Encoding.UTF8.GetByteCount(value);
        var buffer = new byte[byteCount + 1];
        Encoding.UTF8.GetBytes(value, buffer);
        buffer[byteCount] = 0;
        return buffer;
    }

    public static string? ReadColumnString(SafeSqliteStmtHandle stmt, int col)
    {
        if (sqlite3_column_type(stmt, col) == SQLITE_NULL)
        {
            return null;
        }

        var ptr = sqlite3_column_text(stmt, col);
        var len = sqlite3_column_bytes(stmt, col);
        if (ptr == nint.Zero || len <= 0)
        {
            return string.Empty;
        }

        unsafe
        {
            return Encoding.UTF8.GetString((byte*)ptr, len);
        }
    }

    public static string ReadErrorMessage(nint db)
    {
        if (db == nint.Zero)
        {
            return "Unknown SQLite error (null handle).";
        }

        var ptr = sqlite3_errmsg(db);
        return Marshal.PtrToStringUTF8(ptr) ?? "Unknown SQLite error.";
    }

    public static string ReadErrorMessage(SafeSqliteDbHandle db) =>
        db.IsInvalid || db.IsClosed
            ? "Unknown SQLite error (closed handle)."
            : ReadErrorMessage(db.DangerousGetHandle());

    public static void BindNullableText(SafeSqliteStmtHandle stmt, int index, string? value)
    {
        int rc;
        if (value is null)
        {
            rc = sqlite3_bind_null(stmt, index);
        }
        else
        {
            // Always allocate byteCount + 1 so empty string "" passes a valid non-null pointer to SQLite.
            var byteCount = Encoding.UTF8.GetByteCount(value);
            var buffer = new byte[byteCount + 1];
            Encoding.UTF8.GetBytes(value, buffer);
            buffer[byteCount] = 0;
            rc = sqlite3_bind_text(stmt, index, buffer, byteCount, SQLITE_TRANSIENT);
        }

        if (rc != SQLITE_OK)
        {
            throw new InvalidOperationException($"sqlite3_bind_text failed at index {index} with code {rc}.");
        }
    }
}
