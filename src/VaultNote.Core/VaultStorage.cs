using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace VaultNote.Core;

/// <summary>
/// Fælles fil- og sti-sikkerhed for boksmappen. Reparse-punkter (junctions og symboliske links)
/// afvises, filer åbnes med FILE_FLAG_OPEN_REPARSE_POINT og kontrolleres på håndtaget, og
/// midlertidige filer får altid et nyt tilfældigt navn og oprettes med CreateNew.
/// </summary>
internal static class VaultStorage
{
    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint DeleteAccess = 0x00010000;
    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint OpenExisting = 3;
    private const uint OpenAlways = 4;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileFlagDeleteOnClose = 0x04000000;
    private const int ErrorSharingViolation = 32;

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation fileInformation);

    public static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new VaultException("Could not check the vault folder.", ex);
        }
    }

    public static void EnsureNotReparsePoint(string path, string message)
    {
        if (IsReparsePoint(path)) throw new VaultException(message);
    }

    /// <summary>Åbner en fil til læsning uden at følge et link i det sidste led og afviser reparse-punkter.</summary>
    public static FileStream OpenReadNoReparse(string path, string reparseMessage)
    {
        var handle = CreateFileW(path, GenericRead, FileShareRead, IntPtr.Zero, OpenExisting, FileFlagOpenReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            handle.Dispose();
            ThrowOpenError(path, error);
        }
        try
        {
            if (!GetFileInformationByHandle(handle, out var info))
            {
                var error = Marshal.GetLastWin32Error();
                throw new IOException("Could not read the file (Windows error " + error + ").");
            }
            if ((info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                throw new VaultException(reparseMessage);
            return new FileStream(handle, FileAccess.Read, 4096, isAsync: false);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Læser en fil uden at følge links, men højst maxBytes. Størrelsen læses fra det åbne håndtag,
    /// før der allokeres en buffer, og der læses kun den kontrollerede længde. En større fil afvises
    /// uden at blive læst; en kortere fil eller flere bytes end lovet giver en fejl om beskadigede data.
    /// </summary>
    public static byte[] ReadAllBytesNoReparse(string path, string reparseMessage, long maxBytes, string tooLargeMessage)
    {
        using var fs = OpenReadNoReparse(path, reparseMessage);
        var length = fs.Length;
        if (length > maxBytes)
            throw new VaultException(tooLargeMessage);
        var buffer = new byte[checked((int)length)];
        try
        {
            var total = 0;
            while (total < buffer.Length)
            {
                var read = fs.Read(buffer, total, buffer.Length - total);
                if (read == 0)
                    throw new VaultException("The file in the vault is damaged.");
                total += read;
            }
            if (fs.ReadByte() != -1)
                throw new VaultException("The file in the vault is damaged.");
            return buffer;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(buffer);
            throw;
        }
    }

    /// <summary>Skriver til en ny, tilfældigt navngivet temp-fil med CreateNew og erstatter derefter målet atomisk.</summary>
    public static void WriteAtomic(string finalPath, string tempPrefix, Action<FileStream> write)
    {
        var dir = Path.GetDirectoryName(finalPath);
        if (string.IsNullOrEmpty(dir)) dir = ".";
        var tempPath = Path.Combine(dir, tempPrefix + "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                write(fs);
                fs.Flush(true);
            }
            File.Move(tempPath, finalPath, true);
        }
        catch
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* oprydning */ }
            throw;
        }
    }

    /// <summary>
    /// Åbner boksens låsefil helt eksklusivt (ingen deling) med sletning ved luk. Mens håndtaget
    /// er åbent, kan hverken samme proces eller en anden proces åbne låsefilen, så kun én session
    /// kan skrive i boksen. En rest fra en tidligere kørsel genbruges og slettes ved luk.
    /// </summary>
    public static SafeFileHandle OpenExclusiveLockFile(string path)
    {
        var handle = CreateFileW(path, GenericRead | GenericWrite | DeleteAccess, 0, IntPtr.Zero, OpenAlways,
            FileFlagOpenReparsePoint | FileFlagDeleteOnClose, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            handle.Dispose();
            if (error == ErrorSharingViolation)
                throw new VaultException("The vault is already open in another window or program. Close it first.");
            // En mappe-junction på låsefilen åbnes ikke uden FILE_FLAG_BACKUP_SEMANTICS og giver fejl 5.
            if (error == 5 && IsReparsePoint(path))
                throw new VaultException("The vault lock file is a link or junction.");
            if (error == 5)
                throw new VaultException("Could not open the vault. Access was denied.", new UnauthorizedAccessException("Access to the vault folder was denied."));
            throw new VaultException("Could not open the vault.", new IOException("Could not open the vault lock file (Windows error " + error + ")."));
        }
        try
        {
            if (!GetFileInformationByHandle(handle, out var info))
            {
                var error = Marshal.GetLastWin32Error();
                throw new VaultException("Could not open the vault.", new IOException("Could not read the vault lock file (Windows error " + error + ")."));
            }
            if ((info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                throw new VaultException("The vault lock file is a link or junction.");
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Åbner en mappe med delt læsning og skrivning, men uden delt sletning eller omdøbning.
    /// Mens håndtaget er åbent, kan mappen ikke omdøbes eller udskiftes med en junction.
    /// </summary>
    public static SafeFileHandle OpenDirectoryGuard(string path, string reparseMessage, string openErrorMessage)
    {
        var handle = CreateFileW(path, GenericRead, FileShareRead | FileShareWrite, IntPtr.Zero, OpenExisting,
            FileFlagBackupSemantics | FileFlagOpenReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new VaultException(openErrorMessage, new IOException("Windows error " + error + "."));
        }
        try
        {
            if (!GetFileInformationByHandle(handle, out var info))
            {
                var error = Marshal.GetLastWin32Error();
                throw new VaultException(openErrorMessage, new IOException("Windows error " + error + "."));
            }
            if ((info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                throw new VaultException(reparseMessage);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static void ThrowOpenError(string path, int error)
    {
        if (error is 2 or 3) throw new FileNotFoundException("The file was not found.", path);
        if (error == 5) throw new UnauthorizedAccessException("Access to the file was denied.");
        throw new IOException("Could not open the file (Windows error " + error + ").");
    }
}
