using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using ComTypes = System.Runtime.InteropServices.ComTypes;

namespace VaultNote.App;

/// <summary>
/// Et COM-dataobjekt, der lader Stifinder hente en fil direkte fra hukommelsen som en virtuel fil.
/// Der skrives ingen midlertidig fil på disken. Klasserne implementerer kun COM-varianten af
/// IDataObject, så WPF sender kaldene videre hertil.
/// </summary>
[ComVisible(true)]
public sealed class VirtualFileDataObject : System.Runtime.InteropServices.ComTypes.IDataObject
{
    private const int DV_E_FORMATETC = unchecked((int)0x80040064);
    private const int DV_E_TYMED = unchecked((int)0x80040069);
    private const int DV_E_DVASPECT = unchecked((int)0x8004006B);
    private const int OLE_E_ADVISENOTSUPPORTED = unchecked((int)0x80040003);
    private const int E_OUTOFMEMORY = unchecked((int)0x8007000E);

    private const uint GMEM_MOVEABLE = 0x0002;
    private const uint GMEM_ZEROINIT = 0x0040;
    private const uint DROPEFFECT_COPY = 1;
    private const uint FD_ATTRIBUTES = 0x4;
    private const uint FD_FILESIZE = 0x40;
    private const uint FILE_ATTRIBUTE_NORMAL = 0x80;

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint RegisterClipboardFormatW(string format);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalAlloc(uint flags, UIntPtr bytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalFree(IntPtr hMem);

    [DllImport("shlwapi.dll")]
    private static extern IntPtr SHCreateMemStream(byte[]? pInit, uint cbInit);

    private static readonly short FormatFileGroupDescriptor = (short)RegisterClipboardFormatW("FileGroupDescriptorW");
    private static readonly short FormatFileContents = (short)RegisterClipboardFormatW("FileContents");
    private static readonly short FormatPreferredDropEffect = (short)RegisterClipboardFormatW("Preferred DropEffect");

    private readonly string _fileName;
    private readonly long _length;
    private readonly long _writeTimeUtc;
    private byte[]? _data;

    public VirtualFileDataObject(string fileName, byte[] data, DateTime modifiedUtc)
    {
        _fileName = fileName;
        _data = data;
        _length = data.LongLength;
        _writeTimeUtc = modifiedUtc.ToFileTimeUtc();
    }

    /// <summary>Sletter reference og indhold efter trækket.</summary>
    public void Clear()
    {
        if (_data is not null) Array.Clear(_data);
        _data = null;
    }

    private static FORMATETC MakeFormat(short cf, TYMED tymed, int lindex = -1) => new()
    {
        cfFormat = cf,
        ptd = IntPtr.Zero,
        dwAspect = DVASPECT.DVASPECT_CONTENT,
        lindex = lindex,
        tymed = tymed,
    };

    private static STGMEDIUM MakeGlobal(byte[] bytes)
    {
        var hGlobal = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, (UIntPtr)bytes.Length);
        if (hGlobal == IntPtr.Zero)
            throw new COMException("Could not allocate memory.", E_OUTOFMEMORY);
        var ptr = GlobalLock(hGlobal);
        if (ptr == IntPtr.Zero)
        {
            GlobalFree(hGlobal);
            throw new COMException("Could not lock memory.", E_OUTOFMEMORY);
        }
        try
        {
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
        }
        finally
        {
            GlobalUnlock(hGlobal);
        }
        return new STGMEDIUM { tymed = TYMED.TYMED_HGLOBAL, unionmember = hGlobal, pUnkForRelease = null };
    }

    /// <summary>FILEGROUPDESCRIPTORW: cItems (4 bytes) + én FILEDESCRIPTORW (592 bytes).</summary>
    private byte[] GetFileGroupDescriptor()
    {
        var buf = new byte[4 + 592];
        var nameBytes = Encoding.Unicode.GetBytes(_fileName);
        if (nameBytes.Length > 259 * 2)
            throw new COMException("The file name is too long.", DV_E_FORMATETC);

        using var ms = new MemoryStream(buf);
        using var bw = new BinaryWriter(ms);
        bw.Write(1u);                                   // cItems
        bw.Write(FD_ATTRIBUTES | FD_FILESIZE);          // dwFlags
        bw.Write(new byte[16]);                         // clsid
        bw.Write(0u); bw.Write(0u);                     // sizel
        bw.Write(0u); bw.Write(0u);                     // pt
        bw.Write(FILE_ATTRIBUTE_NORMAL);                // dwFileAttributes
        bw.Write(0u); bw.Write(0u);                     // ftCreationTime
        bw.Write(0u); bw.Write(0u);                     // ftLastAccessTime
        bw.Write((uint)(_writeTimeUtc & 0xFFFFFFFF));   // ftLastWriteTime.dwLowDateTime
        bw.Write((uint)(_writeTimeUtc >> 32));          // ftLastWriteTime.dwHighDateTime
        bw.Write((uint)(_length >> 32));                // nFileSizeHigh
        bw.Write((uint)(_length & 0xFFFFFFFF));         // nFileSizeLow
        bw.Write(nameBytes);                            // cFileName (resten er nuller)
        return buf;
    }

    // ---------------------------------------------------------------- IDataObject (COM)

    void ComTypes.IDataObject.GetData(ref FORMATETC format, out STGMEDIUM medium)
    {
        var cf = format.cfFormat;

        if (cf == FormatFileGroupDescriptor && (format.tymed & TYMED.TYMED_HGLOBAL) != 0)
        {
            medium = MakeGlobal(GetFileGroupDescriptor());
            return;
        }

        if (cf == FormatPreferredDropEffect && (format.tymed & TYMED.TYMED_HGLOBAL) != 0)
        {
            var effect = new byte[4];
            BitConverter.GetBytes(DROPEFFECT_COPY).CopyTo(effect, 0);
            medium = MakeGlobal(effect);
            return;
        }

        if (cf == FormatFileContents && format.lindex == 0 && (format.tymed & TYMED.TYMED_ISTREAM) != 0 && _data is not null)
        {
            // En frisk hukommelsesstrøm pr. forespørgsel, så Stifinder kan læse filen i vilkårlige bidder.
            var stream = _data.Length == 0 ? SHCreateMemStream(null, 0) : SHCreateMemStream(_data, (uint)_data.Length);
            if (stream == IntPtr.Zero)
                throw new COMException("Could not create memory stream.", E_OUTOFMEMORY);
            medium = new STGMEDIUM { tymed = TYMED.TYMED_ISTREAM, unionmember = stream, pUnkForRelease = null };
            return;
        }

        throw new COMException("The format is not supported.", DV_E_FORMATETC);
    }

    void ComTypes.IDataObject.GetDataHere(ref FORMATETC format, ref STGMEDIUM medium) =>
        throw new COMException("The format is not supported.", DV_E_FORMATETC);

    int ComTypes.IDataObject.QueryGetData(ref FORMATETC format)
    {
        if ((format.dwAspect & DVASPECT.DVASPECT_CONTENT) == 0)
            throw new COMException("Only DVASPECT_CONTENT is supported.", DV_E_DVASPECT);

        var cf = format.cfFormat;
        if ((cf == FormatFileGroupDescriptor || cf == FormatPreferredDropEffect) && (format.tymed & TYMED.TYMED_HGLOBAL) != 0)
            return 0;
        if (cf == FormatFileContents && format.lindex == 0 && (format.tymed & TYMED.TYMED_ISTREAM) != 0 && _data is not null)
            return 0;

        var known = cf == FormatFileGroupDescriptor || cf == FormatFileContents || cf == FormatPreferredDropEffect;
        throw new COMException("The format is not supported.", known ? DV_E_TYMED : DV_E_FORMATETC);
    }

    int ComTypes.IDataObject.GetCanonicalFormatEtc(ref FORMATETC formatIn, out FORMATETC formatOut)
    {
        formatOut = formatIn;
        return 1; // S_FALSE: same format, no conversion
    }

    void ComTypes.IDataObject.SetData(ref FORMATETC formatIn, ref STGMEDIUM medium, bool release) =>
        throw new COMException("Writing is not supported.", OLE_E_ADVISENOTSUPPORTED);

    IEnumFORMATETC ComTypes.IDataObject.EnumFormatEtc(DATADIR direction)
    {
        if (direction != DATADIR.DATADIR_GET)
            throw new COMException("Read only is supported.", OLE_E_ADVISENOTSUPPORTED);

        return new FormatEnumerator(new[]
        {
            MakeFormat(FormatFileGroupDescriptor, TYMED.TYMED_HGLOBAL),
            MakeFormat(FormatFileContents, TYMED.TYMED_ISTREAM, 0),
            MakeFormat(FormatPreferredDropEffect, TYMED.TYMED_HGLOBAL),
        });
    }

    int ComTypes.IDataObject.DAdvise(ref FORMATETC pFormatetc, ADVF advf, IAdviseSink adviseSink, out int connection)
    {
        connection = 0;
        return OLE_E_ADVISENOTSUPPORTED;
    }

    void ComTypes.IDataObject.DUnadvise(int connection) =>
        throw new COMException("Advise is not supported.", OLE_E_ADVISENOTSUPPORTED);

    int ComTypes.IDataObject.EnumDAdvise(out IEnumSTATDATA enumAdvise)
    {
        enumAdvise = null!;
        return OLE_E_ADVISENOTSUPPORTED;
    }

    /// <summary>Simpel optælling af de tre formater, objektet tilbyder.</summary>
    [ComVisible(true)]
    public sealed class FormatEnumerator : IEnumFORMATETC
    {
        private readonly FORMATETC[] _formats;
        private int _index;

        public FormatEnumerator(FORMATETC[] formats) => _formats = formats;

        public void Clone(out IEnumFORMATETC newEnum) =>
            newEnum = new FormatEnumerator(_formats) { _index = _index };

        public int Next(int celt, FORMATETC[] rgelt, int[] pceltFetched)
        {
            var fetched = 0;
            while (fetched < celt && _index < _formats.Length)
            {
                rgelt[fetched] = _formats[_index];
                fetched++;
                _index++;
            }
            if (pceltFetched is { Length: > 0 })
                pceltFetched[0] = fetched;
            return fetched == celt ? 0 : 1; // S_OK / S_FALSE
        }

        public int Reset()
        {
            _index = 0;
            return 0;
        }

        public int Skip(int celt)
        {
            var target = _index + celt;
            if (target > _formats.Length)
            {
                _index = _formats.Length;
                return 1; // S_FALSE
            }
            _index = Math.Max(0, target);
            return 0;
        }
    }
}
