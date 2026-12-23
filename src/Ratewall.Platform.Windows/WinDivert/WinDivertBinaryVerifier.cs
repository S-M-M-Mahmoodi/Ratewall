using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Ratewall.Platform.Windows.WinDivert;

public sealed record WinDivertVerificationResult(
    bool IsVerified,
    bool DllHashMatched,
    bool SysHashMatched,
    bool SysAuthenticodeValid,
    string? DllSha256,
    string? SysSha256,
    string Message);

/// <summary>
/// [S-02] Verifies official WinDivert 2.2.2-A binaries before NativeLibrary.TryLoad:
/// - Both WinDivert.dll and WinDivert64.sys MUST match pinned official SHA-256 hashes.
/// - WinDivert64.sys MUST additionally pass native WinVerifyTrust Authenticode verification.
/// (Note: Upstream WinDivert 2.2.2-A distributes WinDivert.dll unsigned; hash pinning protects it.)
/// </summary>
public static class WinDivertBinaryVerifier
{
    public const string OfficialWinDivert222ASysSha256 =
        "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

    public const string OfficialWinDivert222ADllSha256 =
        "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";

    private static readonly Guid WintrustActionGenericVerifyV2 =
        new("00aac56b-cd44-11d0-8cc2-00c04fc295ee");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

    [DllImport("wintrust.dll", CallingConvention = CallingConvention.StdCall, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int WinVerifyTrust(nint hwnd, in Guid pgActionId, ref WintrustData pWvtData);

    public static WinDivertVerificationResult VerifyDirectory(string directory)
    {
        var dllPath = Path.Combine(directory, "WinDivert.dll");
        var sysPath = Path.Combine(directory, "WinDivert64.sys");

        if (!File.Exists(dllPath) || !File.Exists(sysPath))
        {
            return new WinDivertVerificationResult(
                false, false, false, false, null, null,
                $"Optional WinDivert 2.2.2-A binaries not found in '{directory}'. Place official WinDivert.dll and WinDivert64.sys alongside Ratewall.exe.");
        }

        string dllHash;
        string sysHash;
        try
        {
            dllHash = ComputeSha256Hex(dllPath);
            sysHash = ComputeSha256Hex(sysPath);
        }
        catch (Exception ex)
        {
            return new WinDivertVerificationResult(
                false, false, false, false, null, null,
                $"Failed to hash WinDivert binaries (possible Defender quarantine or lock): {ex.Message}");
        }

        var dllHashOk = string.Equals(dllHash, OfficialWinDivert222ADllSha256, StringComparison.OrdinalIgnoreCase);
        var sysHashOk = string.Equals(sysHash, OfficialWinDivert222ASysSha256, StringComparison.OrdinalIgnoreCase);

        if (!dllHashOk)
        {
            return new WinDivertVerificationResult(
                false, false, sysHashOk, false, dllHash, sysHash,
                $"Security rejection: WinDivert.dll SHA-256 mismatch (got {dllHash}, expected official 2.2.2-A {OfficialWinDivert222ADllSha256}). Refusing to load.");
        }

        if (!sysHashOk)
        {
            return new WinDivertVerificationResult(
                false, true, false, false, dllHash, sysHash,
                $"Security rejection: WinDivert64.sys SHA-256 mismatch (got {sysHash}, expected official 2.2.2-A {OfficialWinDivert222ASysSha256}). Refusing to load.");
        }

        var sysSigOk = VerifyAuthenticodeSignature(sysPath, out var trustCode);
        if (!sysSigOk)
        {
            return new WinDivertVerificationResult(
                false, true, true, false, dllHash, sysHash,
                $"Security rejection: WinDivert64.sys failed WinVerifyTrust Authenticode check (HRESULT=0x{trustCode:X8}). Refusing to load.");
        }

        return new WinDivertVerificationResult(
            true, true, true, true, dllHash, sysHash,
            "Verified official WinDivert 2.2.2-A (SHA-256 matched for DLL & SYS; Authenticode valid for WinDivert64.sys).");
    }

    public static bool VerifyAuthenticodeSignature(string filePath, out int winVerifyTrustResult)
    {
        var fileInfo = new WintrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WintrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(filePath),
            hFile = nint.Zero,
            pgKnownSubject = nint.Zero
        };

        var fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WintrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var data = new WintrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WintrustData>(),
                pPolicyCallbackData = nint.Zero,
                pSIPClientData = nint.Zero,
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                hWVTStateData = nint.Zero,
                pwszURLReference = nint.Zero,
                dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL,
                dwUIContext = 0
            };

            winVerifyTrustResult = WinVerifyTrust(nint.Zero, in WintrustActionGenericVerifyV2, ref data);

            // Always close WVT state data to avoid handle/memory leak.
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            _ = WinVerifyTrust(nint.Zero, in WintrustActionGenericVerifyV2, ref data);

            return winVerifyTrustResult == 0;
        }
        finally
        {
            Marshal.FreeCoTaskMem(fileInfoPtr);
            Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
        }
    }

    public static string ComputeSha256Hex(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexStringLower(SHA256.HashData(fs));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustFileInfo
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
    }
}
