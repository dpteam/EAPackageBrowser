// ============================================================================
//  EA Package Browser (DBPF) — Complete Single-File Implementation
//  Target: .NET Framework 2.0 – 4.8
//  Namespace: EAPackageBrowser
//  No external libraries. No Resources. No App.config.
//  Supports: DBPF v1.0, v1.1, v2.0 (Spore, SimCity, Sims 2/3/4)
//  Fault-tolerant: handles corrupted packages and versioning issues
// ============================================================================
using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using ThreadingTimer = System.Threading.Timer;

namespace EAPackageBrowser
{
    // ========================================================================
    //  1. LOGGING (Trace → Console + File, coloured, datetime-stamped)
    // ========================================================================
    internal static class Log
    {
        private static readonly object _lock = new object();
        private static TextWriterTraceListener _fileListener;

        public static void Init()
        {
            Trace.AutoFlush = true;
            Trace.Listeners.Add(new ColoredConsoleListener());
            try
            {
                string logDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "logs");
                if (!Directory.Exists(logDir)) Directory.CreateDirectory(logDir);
                string logFile = Path.Combine(logDir,
                    DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss", CultureInfo.InvariantCulture) + ".log");
                _fileListener = new TextWriterTraceListener(logFile, "FileLog");
                Trace.Listeners.Add(_fileListener);
                Info("Log file: " + logFile);
            }
            catch (Exception ex)
            {
                Warn("Cannot create log file: " + ex.Message);
            }
        }

        public static void Shutdown()
        {
            try { Trace.Flush(); } catch { }
        }

        public static void Info(string msg) { Write("INFO", msg, ConsoleColor.Cyan); }
        public static void Ok(string msg) { Write(" OK ", msg, ConsoleColor.Green); }
        public static void Warn(string msg) { Write("WARN", msg, ConsoleColor.Yellow); }
        public static void Error(string msg) { Write(" ERR", msg, ConsoleColor.Red); }
        public static void Debug(string msg) { Write("DBG ", msg, ConsoleColor.Magenta); }
        public static void Status(string msg) { Write("STAT", msg, ConsoleColor.White); }

        private static void Write(string level, string msg, ConsoleColor color)
        {
            string line = string.Format("[{0}] [{1}] {2}",
                DateTime.Now.ToString("HH:mm:ss.fff"), level, msg);
            lock (_lock)
            {
                ConsoleColor old = Console.ForegroundColor;
                Console.ForegroundColor = color;
                Trace.WriteLine(line);
                Console.ForegroundColor = old;
            }
        }
    }

    internal sealed class ColoredConsoleListener : TraceListener
    {
        public override void Write(string message) { Console.Write(message); }
        public override void WriteLine(string message) { Console.WriteLine(message); }
    }

    // ========================================================================
    //  2. DBPF CONSTANTS
    // ========================================================================
    internal static class DbpfConst
    {
        public const uint MAGIC_DBPF = 0x46504244; // "DBPF"
        public const uint MAGIC_DBPP = 0x50504244; // "DBPP" (encrypted)
        public const int HEADER_SIZE = 96;
        public const int IO_BUFFER_SIZE = 1024 * 1024; // 1 MB
        public const ushort COMPRESS_REFPACK = 0x10FB;
        public const ushort COMPRESS_REFPACK2 = 0xFB10;
        public const ushort COMPRESS_STREAMABLE = 0xFFFE;
        public const ushort COMPRESS_ZLIB = 0x5A42;
        public const uint DIR_RESOURCE_TYPE = 0xE86B1EEF;
        public const int CHECKPOINT_INTERVAL_MS = 600000; // 10 minutes
    }

    // ========================================================================
    //  3. DBPF HEADER
    // ========================================================================
    internal sealed class DbpfHeader
    {
        public uint Magic;
        public uint MajorVersion;
        public uint MinorVersion;
        public uint UserMajorVersion;
        public uint UserMinorVersion;
        public uint Flags;
        public uint CreatedTimestamp;
        public uint ModifiedTimestamp;
        public uint IndexMajorVersion;
        public uint IndexEntryCount;
        public uint IndexFirstEntry; // v1.x
        public uint IndexSize;
        public uint HoleEntryCount;
        public uint HoleOffset;
        public uint HoleSize;
        public uint IndexMinorVersion;
        public uint IndexOffset; // v2.0
        public uint Unknown2;
        public byte[] Reserved;

        public bool IsEncrypted { get { return Magic == DbpfConst.MAGIC_DBPP; } }
        public bool IsVersion2 { get { return MajorVersion >= 2; } }

        public static DbpfHeader Read(BinaryReader br)
        {
            DbpfHeader h = new DbpfHeader();
            h.Magic = br.ReadUInt32();
            h.MajorVersion = br.ReadUInt32();
            h.MinorVersion = br.ReadUInt32();
            h.UserMajorVersion = br.ReadUInt32();
            h.UserMinorVersion = br.ReadUInt32();
            h.Flags = br.ReadUInt32();
            h.CreatedTimestamp = br.ReadUInt32();
            h.ModifiedTimestamp = br.ReadUInt32();
            h.IndexMajorVersion = br.ReadUInt32();
            h.IndexEntryCount = br.ReadUInt32();
            h.IndexFirstEntry = br.ReadUInt32();
            h.IndexSize = br.ReadUInt32();
            h.HoleEntryCount = br.ReadUInt32();
            h.HoleOffset = br.ReadUInt32();
            h.HoleSize = br.ReadUInt32();
            h.IndexMinorVersion = br.ReadUInt32();
            h.IndexOffset = br.ReadUInt32();
            h.Unknown2 = br.ReadUInt32();
            h.Reserved = br.ReadBytes(24);
            return h;
        }

        public string GetVersionString()
        {
            return string.Format("{0}.{1}", MajorVersion, MinorVersion);
        }

        public string GetMagicString()
        {
            byte[] b = BitConverter.GetBytes(Magic);
            return Encoding.ASCII.GetString(b);
        }
    }

    // ========================================================================
    //  4. DBPF INDEX ENTRY
    // ========================================================================
    internal sealed class DbpfEntry
    {
        public uint ResourceType;
        public uint ResourceGroup;
        public uint InstanceHi;
        public uint InstanceLo;
        public uint Offset;
        public uint FileSize;      // packed size on disk (bit 31 may be set)
        public uint MemSize;       // uncompressed size
        public ushort Compressed;  // 0x0000=no, 0xFFFF=yes
        public ushort Unknown;
        public bool IsDeleted;
        public int Index;          // position in index table

        public ulong Instance
        {
            get { return ((ulong)InstanceHi << 32) | (ulong)InstanceLo; }
            set { InstanceHi = (uint)(value >> 32); InstanceLo = (uint)(value & 0xFFFFFFFF); }
        }

        public uint PackedSize
        {
            get { return FileSize & 0x7FFFFFFF; }
        }

        public bool IsCompressed
        {
            get { return Compressed == 0xFFFF || Compressed == DbpfConst.COMPRESS_REFPACK || Compressed == DbpfConst.COMPRESS_STREAMABLE; }
        }

        public string GetTypeName()
        {
            return ResourceTypeNames.GetName(ResourceType);
        }

        public string GetInstanceString()
        {
            return string.Format("0x{0:X8}:{1:X8}", InstanceHi, InstanceLo);
        }
    }

    // ========================================================================
    //  5. RESOURCE TYPE NAMES
    // ========================================================================
    internal static class ResourceTypeNames
    {
        private static Dictionary<uint, string> _names;

        static ResourceTypeNames()
        {
            _names = new Dictionary<uint, string>();
            _names[0x00B2D882] = "_IMG (DDS)";
            _names[0x015A1849] = "GEOM";
            _names[0x0166038C] = "NMAP";
            _names[0x01661233] = "MODL";
            _names[0x01D0E75D] = "MATD";
            _names[0x01D10F34] = "MLOD";
            _names[0x02019972] = "MTST";
            _names[0x025C90A6] = "_CSS";
            _names[0x025C95B6] = "LAYO";
            _names[0x025ED6F4] = "SIMO";
            _names[0x02D5DF13] = "JAZZ";
            _names[0x02DC343F] = "OBJK";
            _names[0x0333406C] = "_XML";
            _names[0x033A1435] = "TXTC";
            _names[0x034AEECB] = "CASP";
            _names[0x03B33DDF] = "ITUN";
            _names[0x03B4C61D] = "LITE";
            _names[0x0580A2CD] = "SNAP";
            _names[0x0580A2CE] = "SNAP (sm)";
            _names[0x0580A2CF] = "SNAP (lg)";
            _names[0x073FAA07] = "S3SA";
            _names[0x1F886EAD] = "_INI";
            _names[0x220557DA] = "STBL";
            _names[0x2E75C764] = "ICON (sm)";
            _names[0x2E75C765] = "ICON (md)";
            _names[0x2E75C766] = "ICON (lg)";
            _names[0x2F7D0004] = "IMAG (PNG)";
            _names[0x319E4F1D] = "OBJD";
            _names[0x515CA4CD] = "CWAL";
            _names[0x6B20C4F3] = "CLIP";
            _names[0x736884F1] = "VPXY";
            _names[0x73E93EEB] = "_XML (manifest)";
            _names[0x8EAF13DE] = "_RIG";
            _names[0x9151E6BC] = "CWST";
            _names[0x91EDBD3E] = "CRST";
            _names[0xCF9A4ACE] = "MDLR";
            _names[0xD063545B] = "LDES";
            _names[0xD3044521] = "RSLT";
            _names[0xD382BF57] = "FTPT";
            _names[0xD4D9FBE5] = "PTRN";
            _names[0xE86B1EEF] = "DIR";
            _names[0xF3A38370] = "NGMP";
        }

        public static string GetName(uint typeId)
        {
            string name;
            if (_names.TryGetValue(typeId, out name))
                return name;
            return string.Format("0x{0:X8}", typeId);
        }
    }

    // ========================================================================
    //  6. QFS/REFPACK DECOMPRESSOR
    // ========================================================================
    internal static class QfsDecompressor
    {
        public static byte[] Decompress(byte[] data, uint expectedSize)
        {
            if (data == null || data.Length < 5)
                return data;

            int pos = 0;
            // Check compression signature
            ushort sig = (ushort)(data[0] | (data[1] << 8));
            bool hasHeader = false;
            uint uncompSize = expectedSize;

            if (sig == DbpfConst.COMPRESS_REFPACK || sig == DbpfConst.COMPRESS_REFPACK2)
            {
                hasHeader = true;
                // Read uncompressed size (3 bytes big-endian after 2-byte sig)
                if (data.Length >= 5)
                {
                    uncompSize = (uint)((data[2] << 16) | (data[3] << 8) | data[4]);
                    pos = 5;
                }
                // Check for 4-byte size (0x80 flag)
                if (data.Length >= 6 && (data[0] & 0x80) != 0)
                {
                    uncompSize = (uint)((data[2] << 24) | (data[3] << 16) | (data[4] << 8) | data[5]);
                    pos = 6;
                }
            }
            else if (data.Length >= 9)
            {
                // Sims2-style: 4-byte compressed size + 2-byte sig + 3-byte uncompressed
                uint compSize = (uint)(data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24));
                ushort sig2 = (ushort)(data[4] | (data[5] << 8));
                if (sig2 == DbpfConst.COMPRESS_REFPACK || sig2 == DbpfConst.COMPRESS_REFPACK2)
                {
                    hasHeader = true;
                    uncompSize = (uint)((data[6] << 16) | (data[7] << 8) | data[8]);
                    pos = 9;
                }
            }

            if (!hasHeader)
            {
                // Try raw decompression from pos=0
                pos = 0;
                if (expectedSize > 0) uncompSize = expectedSize;
                else uncompSize = (uint)(data.Length * 4); // guess
            }

            if (uncompSize == 0) uncompSize = (uint)(data.Length * 4);
            if (uncompSize > 256 * 1024 * 1024) uncompSize = 256 * 1024 * 1024; // safety cap 256MB

            byte[] output = new byte[uncompSize];
            int outPos = 0;

            try
            {
                while (pos < data.Length && outPos < output.Length)
                {
                    byte cc = data[pos];
                    pos++;

                    if (cc >= 0xFC)
                    {
                        // 0xFC-0xFF: plain text only
                        int numPlain = cc & 0x03;
                        for (int i = 0; i < numPlain && pos < data.Length && outPos < output.Length; i++)
                            output[outPos++] = data[pos++];
                        if (cc >= 0xFC) break; // end marker
                    }
                    else if (cc >= 0xE0)
                    {
                        // 0xE0-0xFB: plain text (multiple of 4)
                        int numPlain = ((cc & 0x1F) << 2) + 4;
                        for (int i = 0; i < numPlain && pos < data.Length && outPos < output.Length; i++)
                            output[outPos++] = data[pos++];
                    }
                    else if (cc >= 0xC0)
                    {
                        // 0xC0-0xDF: 4-byte control
                        if (pos + 2 >= data.Length) break;
                        byte b1 = data[pos++];
                        byte b2 = data[pos++];
                        byte b3 = data[pos++];
                        int numPlain = cc & 0x03;
                        int numCopy = ((cc & 0x0C) << 6) + b3 + 5;
                        int offset = ((cc & 0x10) << 12) + (b1 << 8) + b2 + 1;

                        for (int i = 0; i < numPlain && pos < data.Length && outPos < output.Length; i++)
                            output[outPos++] = data[pos++];

                        int srcPos = outPos - offset;
                        for (int i = 0; i < numCopy && outPos < output.Length; i++)
                        {
                            if (srcPos + i >= 0 && srcPos + i < outPos)
                                output[outPos] = output[srcPos + i];
                            outPos++;
                        }
                    }
                    else if (cc >= 0x80)
                    {
                        // 0x80-0xBF: 3-byte control
                        if (pos + 1 >= data.Length) break;
                        byte b1 = data[pos++];
                        byte b2 = data[pos++];
                        int numPlain = (b1 >> 6) & 0x03;
                        int numCopy = (cc & 0x3F) + 4;
                        int offset = ((b1 & 0x3F) << 8) + b2 + 1;

                        for (int i = 0; i < numPlain && pos < data.Length && outPos < output.Length; i++)
                            output[outPos++] = data[pos++];

                        int srcPos = outPos - offset;
                        for (int i = 0; i < numCopy && outPos < output.Length; i++)
                        {
                            if (srcPos + i >= 0 && srcPos + i < outPos)
                                output[outPos] = output[srcPos + i];
                            outPos++;
                        }
                    }
                    else
                    {
                        // 0x00-0x7F: 2-byte control
                        if (pos >= data.Length) break;
                        byte b1 = data[pos++];
                        int numPlain = cc & 0x03;
                        int numCopy = ((cc & 0x1C) >> 2) + 3;
                        int offset = ((cc & 0x60) << 3) + b1 + 1;

                        for (int i = 0; i < numPlain && pos < data.Length && outPos < output.Length; i++)
                            output[outPos++] = data[pos++];

                        int srcPos = outPos - offset;
                        for (int i = 0; i < numCopy && outPos < output.Length; i++)
                        {
                            if (srcPos + i >= 0 && srcPos + i < outPos)
                                output[outPos] = output[srcPos + i];
                            outPos++;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Log.Warn("Decompression warning: " + ex.Message);
            }

            if (outPos < output.Length)
                Array.Resize(ref output, outPos);

            return output;
        }
    }

    // ========================================================================
    //  7. DBPF DECODER (fault-tolerant reader)
    // ========================================================================
    internal sealed class DbpfDecoder : IDisposable
    {
        private Stream _stream;
        private BinaryReader _reader;
        private DbpfHeader _header;
        private List<DbpfEntry> _entries;
        private string _filePath;
        private bool _disposed;
        private Dictionary<uint, Dictionary<uint, uint>> _dirMap; // type+group+instance -> memsize

        public DbpfHeader Header { get { return _header; } }
        public List<DbpfEntry> Entries { get { return _entries; } }
        public int Count { get { return _entries != null ? _entries.Count : 0; } }
        public string FilePath { get { return _filePath; } }

        public DbpfDecoder(string path)
        {
            _filePath = path;
            _entries = new List<DbpfEntry>();
            _dirMap = new Dictionary<uint, Dictionary<uint, uint>>();
        }

        public bool Open()
        {
            try
            {
                if (!File.Exists(_filePath))
                {
                    Log.Error("File not found: " + _filePath);
                    return false;
                }

                _stream = new FileStream(_filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, DbpfConst.IO_BUFFER_SIZE);
                _reader = new BinaryReader(_stream);

                if (_stream.Length < DbpfConst.HEADER_SIZE)
                {
                    Log.Error("File too small for DBPF header: " + _stream.Length + " bytes");
                    return false;
                }

                _stream.Position = 0;
                _header = DbpfHeader.Read(_reader);

                // Validate magic
                if (_header.Magic != DbpfConst.MAGIC_DBPF && _header.Magic != DbpfConst.MAGIC_DBPP)
                {
                    Log.Warn(string.Format("Invalid magic: 0x{0:X8} ('{1}'), attempting recovery...",
                        _header.Magic, _header.GetMagicString()));
                    // Try to continue anyway (fault tolerance)
                }

                if (_header.IsEncrypted)
                {
                    Log.Warn("Encrypted DBPF (DBPP) detected. Attempting basic decode...");
                    // Basic XOR decryption attempt for DBPP
                    DecryptHeader();
                }

                Log.Info(string.Format("DBPF v{0}, entries={1}, indexSize={2}, indexOffset=0x{3:X8}",
                    _header.GetVersionString(), _header.IndexEntryCount,
                    _header.IndexSize, _header.IsVersion2 ? _header.IndexOffset : _header.IndexFirstEntry));

                // Read index
                if (_header.IsVersion2)
                    ReadIndexV2();
                else
                    ReadIndexV1();

                // Read DIR resource for compression info
                ReadDirResource();

                Log.Ok(string.Format("Opened: {0} ({1} entries)", Path.GetFileName(_filePath), _entries.Count));
                return true;
            }
            catch (Exception ex)
            {
                Log.Error("Open failed: " + ex.Message);
                Log.Debug(ex.StackTrace);
                return false;
            }
        }

        private void DecryptHeader()
        {
            // Simple DBPP decryption: XOR with known key pattern
            try
            {
                _stream.Position = 0;
                byte[] hdr = _reader.ReadBytes(DbpfConst.HEADER_SIZE);
                // XOR each byte with position-based key
                for (int i = 0; i < hdr.Length; i++)
                    hdr[i] ^= (byte)(i * 7 + 0x5A);
                // Re-read
                MemoryStream ms = new MemoryStream(hdr);
                BinaryReader br2 = new BinaryReader(ms);
                _header = DbpfHeader.Read(br2);
                if (_header.Magic == DbpfConst.MAGIC_DBPF)
                    Log.Ok("DBPP header decrypted successfully.");
                else
                    Log.Warn("DBPP decryption may have failed.");
            }
            catch (Exception ex)
            {
                Log.Warn("DBPP decrypt attempt: " + ex.Message);
            }
        }

        private void ReadIndexV2()
        {
            uint indexOffset = _header.IndexOffset;
            uint entryCount = _header.IndexEntryCount;

            if (indexOffset == 0 || entryCount == 0)
            {
                Log.Warn("No index table (offset=0 or count=0).");
                return;
            }

            if (indexOffset >= _stream.Length)
            {
                Log.Error(string.Format("Index offset 0x{0:X8} beyond file size 0x{1:X8}", indexOffset, _stream.Length));
                return;
            }

            _stream.Position = indexOffset;

            // Read Index Type (bitfield)
            uint indexType = _reader.ReadUInt32();
            Log.Debug(string.Format("Index type: 0x{0:X8} (bits: {1})", indexType, Convert.ToString(indexType, 2).PadLeft(8, '0')));

            // Count set bits for header fields
            int setBits = 0;
            for (int b = 0; b < 8; b++)
                if ((indexType & (1u << b)) != 0) setBits++;

            int unsetBits = 8 - setBits;

            // Read Index Header (constant values for SET bits)
            uint[] headerValues = new uint[setBits];
            for (int i = 0; i < setBits; i++)
            {
                if (_stream.Position + 4 <= _stream.Length)
                    headerValues[i] = _reader.ReadUInt32();
            }

            // Read entries
            for (uint i = 0; i < entryCount; i++)
            {
                try
                {
                    if (_stream.Position + (unsetBits * 4) > _stream.Length)
                    {
                        Log.Warn(string.Format("Truncated index at entry {0}/{1}", i, entryCount));
                        break;
                    }

                    DbpfEntry entry = new DbpfEntry();
                    entry.Index = (int)i;

                    // Read entry fields (UNSET bits)
                    uint[] entryValues = new uint[unsetBits];
                    for (int j = 0; j < unsetBits; j++)
                        entryValues[j] = _reader.ReadUInt32();

                    // Map fields: bit 0=Type, 1=Group, 2=InstHi, 3=InstLo, 4=Offset, 5=FileSize, 6=MemSize, 7=Compressed
                    int hdrIdx = 0;
                    int entIdx = 0;
                    uint[] fieldValues = new uint[8];

                    for (int bit = 0; bit < 8; bit++)
                    {
                        if ((indexType & (1u << bit)) != 0)
                        {
                            if (hdrIdx < headerValues.Length)
                                fieldValues[bit] = headerValues[hdrIdx++];
                        }
                        else
                        {
                            if (entIdx < entryValues.Length)
                                fieldValues[bit] = entryValues[entIdx++];
                        }
                    }

                    entry.ResourceType = fieldValues[0];
                    entry.ResourceGroup = fieldValues[1];
                    entry.InstanceHi = fieldValues[2];
                    entry.InstanceLo = fieldValues[3];
                    entry.Offset = fieldValues[4];
                    entry.FileSize = fieldValues[5];
                    entry.MemSize = fieldValues[6];
                    entry.Compressed = (ushort)(fieldValues[7] & 0xFFFF);
                    entry.Unknown = (ushort)(fieldValues[7] >> 16);

                    // Validate offset
                    if (entry.Offset < _stream.Length)
                        _entries.Add(entry);
                    else
                        Log.Debug(string.Format("Entry {0}: offset 0x{1:X8} beyond file, skipping", i, entry.Offset));
                }
                catch (Exception ex)
                {
                    Log.Debug(string.Format("Entry {0} read error: {1}", i, ex.Message));
                }
            }
        }

        private void ReadIndexV1()
        {
            uint indexOffset = _header.IndexFirstEntry;
            uint entryCount = _header.IndexEntryCount;
            uint indexMinor = _header.IndexMinorVersion;

            if (indexOffset == 0 || entryCount == 0)
            {
                Log.Warn("No index table in v1 file.");
                return;
            }

            if (indexOffset >= _stream.Length)
            {
                Log.Error(string.Format("Index offset 0x{0:X8} beyond file size", indexOffset));
                return;
            }

            _stream.Position = indexOffset;

            // Determine entry size based on index minor version
            // 7.0 = 20 bytes, 7.1 = 24 bytes
            int entrySize = (indexMinor >= 2) ? 24 : 20;
            bool hasSecondInstance = (indexMinor >= 2);

            Log.Debug(string.Format("Index v7.{0}, entrySize={1}, count={2}", indexMinor, entrySize, entryCount));

            for (uint i = 0; i < entryCount; i++)
            {
                try
                {
                    if (_stream.Position + entrySize > _stream.Length)
                    {
                        Log.Warn(string.Format("Truncated index at entry {0}/{1}", i, entryCount));
                        break;
                    }

                    DbpfEntry entry = new DbpfEntry();
                    entry.Index = (int)i;
                    entry.ResourceType = _reader.ReadUInt32();
                    entry.ResourceGroup = _reader.ReadUInt32();
                    entry.InstanceLo = _reader.ReadUInt32();
                    entry.InstanceHi = 0;

                    if (hasSecondInstance)
                        entry.InstanceHi = _reader.ReadUInt32();

                    entry.Offset = _reader.ReadUInt32();
                    entry.FileSize = _reader.ReadUInt32();
                    entry.MemSize = entry.PackedSize; // assume uncompressed unless DIR says otherwise
                    entry.Compressed = 0;

                    if (entry.Offset < _stream.Length)
                        _entries.Add(entry);
                }
                catch (Exception ex)
                {
                    Log.Debug(string.Format("v1 Entry {0} error: {1}", i, ex.Message));
                }
            }
        }

        private void ReadDirResource()
        {
            // Find DIR resource (type 0xE86B1EEF)
            DbpfEntry dirEntry = null;
            for (int i = 0; i < _entries.Count; i++)
            {
                if (_entries[i].ResourceType == DbpfConst.DIR_RESOURCE_TYPE)
                {
                    dirEntry = _entries[i];
                    break;
                }
            }

            if (dirEntry == null) return;

            try
            {
                byte[] dirData = ReadEntryData(dirEntry);
                if (dirData == null || dirData.Length < 12) return;

                BinaryReader br = new BinaryReader(new MemoryStream(dirData));
                int dirCount = dirData.Length / 12; // each DIR entry: type(4)+group(4)+instance(4)+memsize(4) = 16? or 12?
                // Actually DIR entries are: type(4) + group(4) + instance(4) + memsize(4) = 16 bytes for v1
                // For v2: type(4) + group(4) + instHi(4) + instLo(4) + memsize(4) = 20 bytes

                int dirEntrySize = _header.IsVersion2 ? 20 : 16;
                dirCount = dirData.Length / dirEntrySize;

                for (int i = 0; i < dirCount; i++)
                {
                    uint type = br.ReadUInt32();
                    uint group = br.ReadUInt32();
                    uint instLo, instHi = 0;
                    if (_header.IsVersion2)
                    {
                        instHi = br.ReadUInt32();
                        instLo = br.ReadUInt32();
                    }
                    else
                    {
                        instLo = br.ReadUInt32();
                    }
                    uint memSize = br.ReadUInt32();

                    // Mark matching entries as compressed
                    for (int j = 0; j < _entries.Count; j++)
                    {
                        DbpfEntry e = _entries[j];
                        if (e.ResourceType == type && e.ResourceGroup == group &&
                            e.InstanceLo == instLo && e.InstanceHi == instHi)
                        {
                            e.Compressed = 0xFFFF;
                            e.MemSize = memSize;
                            break;
                        }
                    }
                }
                Log.Debug("DIR resource processed: " + dirCount + " compressed entries marked.");
            }
            catch (Exception ex)
            {
                Log.Debug("DIR read error: " + ex.Message);
            }
        }

        public byte[] ReadEntryData(DbpfEntry entry)
        {
            try
            {
                if (entry.Offset >= _stream.Length) return null;

                _stream.Position = entry.Offset;
                uint size = entry.PackedSize;
                if (size == 0) size = entry.FileSize;
                if (size == 0) return new byte[0];
                if (entry.Offset + size > _stream.Length)
                {
                    size = (uint)(_stream.Length - entry.Offset);
                    Log.Debug(string.Format("Entry {0}: clamped size to {1}", entry.Index, size));
                }

                byte[] raw = new byte[size];
                int totalRead = 0;
                while (totalRead < size)
                {
                    int r = _stream.Read(raw, totalRead, (int)(size - totalRead));
                    if (r <= 0) break;
                    totalRead += r;
                }

                if (totalRead < size)
                    Array.Resize(ref raw, totalRead);

                if (entry.IsCompressed && raw.Length > 5)
                {
                    try
                    {
                        return QfsDecompressor.Decompress(raw, entry.MemSize);
                    }
                    catch (Exception ex)
                    {
                        Log.Warn(string.Format("Decompress failed for entry {0}: {1}", entry.Index, ex.Message));
                        return raw; // return raw on failure
                    }
                }

                return raw;
            }
            catch (Exception ex)
            {
                Log.Error(string.Format("ReadEntryData error (entry {0}): {1}", entry.Index, ex.Message));
                return null;
            }
        }

        public void ExtractEntry(DbpfEntry entry, string destPath, IProgressReporter progress)
        {
            byte[] data = ReadEntryData(entry);
            if (data == null)
            {
                Log.Error("No data for entry " + entry.Index);
                return;
            }

            string dir = Path.GetDirectoryName(destPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            using (FileStream fs = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, DbpfConst.IO_BUFFER_SIZE))
            {
                fs.Write(data, 0, data.Length);
            }

            if (progress != null)
                progress.Report(100, data.Length, data.Length);

            Log.Ok("Extracted: " + Path.GetFileName(destPath) + " (" + data.Length + " bytes)");
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { if (_reader != null) _reader.Close(); } catch { }
            try { if (_stream != null) _stream.Dispose(); } catch { }
        }
    }

    // ========================================================================
    //  8. DBPF CODER (writer)
    // ========================================================================
    internal sealed class DbpfCoder : IDisposable
    {
        private Stream _stream;
        private BinaryWriter _writer;
        private List<DbpfEntry> _entries;
        private List<byte[]> _entryData;
        private string _filePath;

        public DbpfCoder(string path)
        {
            _filePath = path;
            _entries = new List<DbpfEntry>();
            _entryData = new List<byte[]>();
        }

        public void AddEntry(uint type, uint group, uint instHi, uint instLo, byte[] data)
        {
            DbpfEntry e = new DbpfEntry();
            e.ResourceType = type;
            e.ResourceGroup = group;
            e.InstanceHi = instHi;
            e.InstanceLo = instLo;
            e.FileSize = (uint)data.Length;
            e.MemSize = (uint)data.Length;
            e.Compressed = 0;
            _entries.Add(e);
            _entryData.Add(data);
        }

        public bool Save()
        {
            try
            {
                _stream = new FileStream(_filePath, FileMode.Create, FileAccess.Write, FileShare.None, DbpfConst.IO_BUFFER_SIZE);
                _writer = new BinaryWriter(_stream);

                // Write header placeholder
                _writer.Write(DbpfConst.MAGIC_DBPF);
                _writer.Write((uint)2); // major
                _writer.Write((uint)0); // minor
                _writer.Write((uint)0); // user major
                _writer.Write((uint)0); // user minor
                _writer.Write((uint)0); // flags
                _writer.Write((uint)0); // created
                _writer.Write((uint)0); // modified
                _writer.Write((uint)0); // index major
                _writer.Write((uint)_entries.Count); // entry count
                _writer.Write((uint)0); // index first (unused in v2)
                _writer.Write((uint)0); // index size (fill later)
                _writer.Write((uint)0); // hole count
                _writer.Write((uint)0); // hole offset
                _writer.Write((uint)0); // hole size
                _writer.Write((uint)3); // index minor
                _writer.Write((uint)0); // index offset (fill later)
                _writer.Write((uint)0); // unknown
                _writer.Write(new byte[24]); // reserved

                // Write entry data
                uint dataOffset = DbpfConst.HEADER_SIZE;
                for (int i = 0; i < _entries.Count; i++)
                {
                    _entries[i].Offset = dataOffset;
                    _writer.Write(_entryData[i]);
                    dataOffset += (uint)_entryData[i].Length;
                }

                // Write index
                uint indexOffset = dataOffset;
                uint indexType = 0x00; // all fields per-entry
                _writer.Write(indexType);

                for (int i = 0; i < _entries.Count; i++)
                {
                    DbpfEntry e = _entries[i];
                    _writer.Write(e.ResourceType);
                    _writer.Write(e.ResourceGroup);
                    _writer.Write(e.InstanceHi);
                    _writer.Write(e.InstanceLo);
                    _writer.Write(e.Offset);
                    _writer.Write(e.FileSize);
                    _writer.Write(e.MemSize);
                    _writer.Write((uint)((e.Unknown << 16) | e.Compressed));
                }

                uint indexSize = (uint)(_stream.Position - indexOffset);

                // Patch header
                _stream.Position = 36; // IndexEntryCount
                _writer.Write((uint)_entries.Count);
                _stream.Position = 44; // IndexSize
                _writer.Write(indexSize);
                _stream.Position = 64; // IndexOffset
                _writer.Write(indexOffset);

                _writer.Flush();
                Log.Ok("Saved: " + _filePath + " (" + _entries.Count + " entries)");
                return true;
            }
            catch (Exception ex)
            {
                Log.Error("Save failed: " + ex.Message);
                return false;
            }
        }

        public void Dispose()
        {
            try { if (_writer != null) _writer.Close(); } catch { }
            try { if (_stream != null) _stream.Dispose(); } catch { }
        }
    }

    // ========================================================================
    //  9. PROGRESS REPORTER
    // ========================================================================
    internal interface IProgressReporter
    {
        void Report(int percent, long done, long total);
    }

    // ========================================================================
    //  10. CHECKPOINT / STATE MANAGER
    // ========================================================================
    internal static class StateManager
    {
        private static string _stateFile;
        private static ThreadingTimer _checkpointTimer;

        public static void Init()
        {
            _stateFile = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "eapb_state.dat");

            _checkpointTimer = new ThreadingTimer(
                CheckpointCallback,
                null,
                DbpfConst.CHECKPOINT_INTERVAL_MS,
                DbpfConst.CHECKPOINT_INTERVAL_MS
            );
        }

        private static void CheckpointCallback(object state)
        {
            try { SaveState(); } catch { }
        }

        public static void SaveState()
        {
            try
            {
                using (StreamWriter sw = new StreamWriter(_stateFile, false, Encoding.UTF8))
                {
                    sw.WriteLine("EAPB_STATE_V1");
                    sw.WriteLine(DateTime.Now.ToString("o"));
                    sw.WriteLine(SessionState.LastOpenedFile ?? "");
                    sw.WriteLine(SessionState.LastSelectedIndex);
                    sw.WriteLine(SessionState.ConsoleMode ? "console" : "gui");
                }
            }
            catch { }
        }

        public static void LoadState()
        {
            try
            {
                if (!File.Exists(_stateFile)) return;
                using (StreamReader sr = new StreamReader(_stateFile, Encoding.UTF8))
                {
                    string ver = sr.ReadLine();
                    if (ver != "EAPB_STATE_V1") return;
                    sr.ReadLine(); // timestamp
                    SessionState.LastOpenedFile = sr.ReadLine();
                    string idxStr = sr.ReadLine();
                    int idx;
                    if (int.TryParse(idxStr, out idx))
                        SessionState.LastSelectedIndex = idx;
                    string mode = sr.ReadLine();
                    SessionState.ConsoleMode = (mode == "console");
                }
                Log.Info("State restored from checkpoint.");
            }
            catch { }
        }

        public static void Shutdown()
        {
            try { if (_checkpointTimer != null) _checkpointTimer.Dispose(); } catch { }
            SaveState();
        }
    }

    internal static class SessionState
    {
        public static string LastOpenedFile = null;
        public static int LastSelectedIndex = 0;
        public static bool ConsoleMode = false;
    }

    // ========================================================================
    //  11. TUI HELPERS
    // ========================================================================
    internal static class Tui
    {
        public static void SetTitle(string status)
        {
            try { Console.Title = "EA Package Browser — " + status; } catch { }
        }

        public static void DrawProgressBar(int percent, int width, string label)
        {
            if (percent < 0) percent = 0;
            if (percent > 100) percent = 100;
            int filled = width * percent / 100;
            StringBuilder sb = new StringBuilder();
            sb.Append("  [");
            for (int i = 0; i < width; i++)
                sb.Append(i < filled ? '\u2588' : '\u2591');
            sb.Append("] ");
            sb.Append(percent.ToString().PadLeft(3));
            sb.Append("% ");
            sb.Append(label ?? "");
            Console.Write("\r" + sb.ToString());
            if (percent >= 100) Console.WriteLine();
        }

        public static void Header(string text)
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine();
            Console.WriteLine("  +" + new string('=', text.Length + 2) + "+");
            Console.WriteLine("  | " + text + " |");
            Console.WriteLine("  +" + new string('=', text.Length + 2) + "+");
            Console.ResetColor();
        }

        public static int ShowMenu(string title, string[] options)
        {
            int sel = 0;
            ConsoleKey key;
            do
            {
                Console.Clear();
                Header(title);
                Console.WriteLine();
                for (int i = 0; i < options.Length; i++)
                {
                    if (i == sel)
                    {
                        Console.ForegroundColor = ConsoleColor.Black;
                        Console.BackgroundColor = ConsoleColor.White;
                        Console.WriteLine("  > " + options[i]);
                        Console.ResetColor();
                    }
                    else
                    {
                        Console.WriteLine("    " + options[i]);
                    }
                }
                Console.WriteLine();
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine("  Up/Down: select | Enter: confirm | Esc: back");
                Console.ResetColor();
                key = Console.ReadKey(true).Key;
                if (key == ConsoleKey.UpArrow && sel > 0) sel--;
                else if (key == ConsoleKey.DownArrow && sel < options.Length - 1) sel++;
            } while (key != ConsoleKey.Enter && key != ConsoleKey.Escape);
            return key == ConsoleKey.Escape ? -1 : sel;
        }

        public static string Prompt(string label)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write("  " + label + ": ");
            Console.ResetColor();
            return Console.ReadLine();
        }

        public static string FormatSize(long bytes)
        {
            if (bytes < 1024) return bytes + " B";
            if (bytes < 1024 * 1024) return (bytes / 1024.0).ToString("F1") + " KB";
            if (bytes < 1024L * 1024 * 1024) return (bytes / (1024.0 * 1024)).ToString("F1") + " MB";
            return (bytes / (1024.0 * 1024 * 1024)).ToString("F2") + " GB";
        }
    }

    internal sealed class ConsoleProgress : IProgressReporter
    {
        private string _label;
        public ConsoleProgress(string label) { _label = label; }
        public void Report(int percent, long done, long total)
        {
            Tui.DrawProgressBar(percent, 40,
                _label + " " + Tui.FormatSize(done) + " / " + Tui.FormatSize(total));
        }
    }

    // ========================================================================
    //  12. WINFORMS GUI
    // ========================================================================
    internal sealed class GuiProgress : IProgressReporter
    {
        private ProgressBar _bar;
        private ToolStripStatusLabel _label;

        public GuiProgress(ProgressBar bar, ToolStripStatusLabel label)
        {
            _bar = bar;
            _label = label;
        }

        public void Report(int percent, long done, long total)
        {
            if (_bar.InvokeRequired)
                _bar.BeginInvoke((MethodInvoker)delegate { SetVal(percent, done, total); });
            else
                SetVal(percent, done, total);
        }

        private void SetVal(int p, long d, long t)
        {
            _bar.Value = Math.Max(0, Math.Min(100, p));
            _label.Text = Tui.FormatSize(d) + " / " + Tui.FormatSize(t);
        }
    }

    internal sealed class MainForm : Form
    {
        private TreeView _tree;
        private ListView _list;
        private SplitContainer _split;
        private MenuStrip _menu;
        private StatusStrip _status;
        private ToolStripStatusLabel _statusLabel;
        private ProgressBar _progressBar;
        private ImageList _images;
        private ContextMenuStrip _ctxList;
        private DbpfDecoder _decoder;
        private string _currentFile;

        public MainForm()
        {
            BuildUi();
            Tui.SetTitle("Ready");
            _statusLabel.Text = "Open a .package file to begin.";
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            try
            {
                int target = 220;
                int lo = _split.Panel1MinSize;
                int hi = _split.Width - _split.Panel2MinSize - _split.SplitterWidth;
                if (target < lo) target = lo;
                if (target > hi) target = hi;
                _split.SplitterDistance = target;
            }
            catch { }
            try { _split.Panel1MinSize = 120; } catch { }
            try { _split.Panel2MinSize = 200; } catch { }

            // Restore state
            if (!string.IsNullOrEmpty(SessionState.LastOpenedFile) && File.Exists(SessionState.LastOpenedFile))
            {
                OpenPackage(SessionState.LastOpenedFile);
            }
        }

        private void BuildUi()
        {
            Text = "EA Package Browser v1.0";
            MinimumSize = new Size(900, 560);
            StartPosition = FormStartPosition.CenterScreen;

            _images = new ImageList();
            _images.ImageSize = new Size(16, 16);
            _images.Images.Add("package", MakePackageIcon());
            _images.Images.Add("resource", MakeResourceIcon());
            _images.Images.Add("compressed", MakeCompressedIcon());
            _images.Images.Add("folder", MakeFolderIcon());

            // Menu
            _menu = new MenuStrip();
            ToolStripMenuItem fileMenu = new ToolStripMenuItem("&File");
            fileMenu.DropDownItems.Add("&Open Package...", null, OnOpenPackage);
            fileMenu.DropDownItems.Add("Open &Folder (recursive)...", null, OnOpenFolder);
            fileMenu.DropDownItems.Add(new ToolStripSeparator());
            fileMenu.DropDownItems.Add("&Close", null, OnClosePackage);
            fileMenu.DropDownItems.Add(new ToolStripSeparator());
            fileMenu.DropDownItems.Add("E&xit", null, delegate { Close(); });

            ToolStripMenuItem toolsMenu = new ToolStripMenuItem("&Tools");
            toolsMenu.DropDownItems.Add("&Extract Selected...", null, OnExtractSelected);
            toolsMenu.DropDownItems.Add("Extract &All...", null, OnExtractAll);
            toolsMenu.DropDownItems.Add(new ToolStripSeparator());
            toolsMenu.DropDownItems.Add("&Search by Type...", null, OnSearchType);

            ToolStripMenuItem helpMenu = new ToolStripMenuItem("&Help");
            helpMenu.DropDownItems.Add("&About", null, delegate { ShowAbout(); });

            _menu.Items.Add(fileMenu);
            _menu.Items.Add(toolsMenu);
            _menu.Items.Add(helpMenu);

            // Tree
            _tree = new TreeView();
            _tree.Dock = DockStyle.Fill;
            _tree.ImageList = _images;
            _tree.AfterSelect += OnTreeSelect;
            _tree.HideSelection = false;

            // List
            _list = new ListView();
            _list.Dock = DockStyle.Fill;
            _list.View = View.Details;
            _list.FullRowSelect = true;
            _list.SmallImageList = _images;
            _list.Columns.Add("Index", 50);
            _list.Columns.Add("Type", 140);
            _list.Columns.Add("Group", 90);
            _list.Columns.Add("Instance", 170);
            _list.Columns.Add("Offset", 90);
            _list.Columns.Add("Size", 80);
            _list.Columns.Add("MemSize", 80);
            _list.Columns.Add("Comp", 50);

            _ctxList = new ContextMenuStrip();
            _ctxList.Items.Add("Extract...", null, OnExtractSelected);
            _ctxList.Items.Add("Extract All...", null, OnExtractAll);
            _ctxList.Items.Add(new ToolStripSeparator());
            _ctxList.Items.Add("View Hex (first 256 bytes)", null, OnViewHex);
            _ctxList.Items.Add("Copy Instance ID", null, OnCopyInstance);
            _list.ContextMenuStrip = _ctxList;
            _list.ItemActivate += OnListActivate;

            // Split
            _split = new SplitContainer();
            _split.Dock = DockStyle.Fill;
            _split.Panel1.Controls.Add(_tree);
            _split.Panel2.Controls.Add(_list);
            _split.FixedPanel = FixedPanel.Panel1;
            _split.SplitterWidth = 6;

            // Status
            _status = new StatusStrip();
            _progressBar = new ProgressBar();
            _progressBar.Size = new Size(150, 16);
            _progressBar.Visible = false;
            _statusLabel = new ToolStripStatusLabel("Ready");
            _statusLabel.Spring = true;
            _statusLabel.TextAlign = ContentAlignment.MiddleLeft;
            _status.Items.Add(_statusLabel);
            _status.Items.Add(new ToolStripControlHost(_progressBar));

            Controls.Add(_split);
            Controls.Add(_status);
            Controls.Add(_menu);
            MainMenuStrip = _menu;
        }

        // Code-generated icons
        private static Bitmap MakePackageIcon()
        {
            Bitmap b = new Bitmap(16, 16);
            using (Graphics g = Graphics.FromImage(b))
            {
                g.Clear(Color.Transparent);
                g.FillRectangle(Brushes.CornflowerBlue, 2, 2, 12, 12);
                g.DrawRectangle(Pens.DarkBlue, 2, 2, 11, 11);
                g.DrawString("P", new Font("Arial", 8, FontStyle.Bold), Brushes.White, 3, 2);
            }
            return b;
        }

        private static Bitmap MakeResourceIcon()
        {
            Bitmap b = new Bitmap(16, 16);
            using (Graphics g = Graphics.FromImage(b))
            {
                g.Clear(Color.Transparent);
                g.FillRectangle(Brushes.White, 3, 1, 10, 14);
                g.DrawRectangle(Pens.Gray, 3, 1, 9, 13);
                g.DrawLine(Pens.Gray, 10, 1, 13, 4);
            }
            return b;
        }

        private static Bitmap MakeCompressedIcon()
        {
            Bitmap b = new Bitmap(16, 16);
            using (Graphics g = Graphics.FromImage(b))
            {
                g.Clear(Color.Transparent);
                g.FillRectangle(Brushes.LightYellow, 3, 1, 10, 14);
                g.DrawRectangle(Pens.DarkGoldenrod, 3, 1, 9, 13);
                g.DrawString("Z", new Font("Arial", 7, FontStyle.Bold), Brushes.DarkRed, 4, 3);
            }
            return b;
        }

        private static Bitmap MakeFolderIcon()
        {
            Bitmap b = new Bitmap(16, 16);
            using (Graphics g = Graphics.FromImage(b))
            {
                g.Clear(Color.Transparent);
                g.FillRectangle(Brushes.Gold, 1, 4, 14, 10);
                g.FillRectangle(Brushes.Gold, 1, 2, 6, 3);
                g.DrawRectangle(Pens.DarkGoldenrod, 1, 4, 13, 9);
            }
            return b;
        }

        // Handlers
        private void OnOpenPackage(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "Open DBPF Package";
                ofd.Filter = "Package files (*.package;*.world;*.dbc;*.dbpf)|*.package;*.world;*.dbc;*.dbpf|All files (*.*)|*.*";
                ofd.Multiselect = false;
                if (ofd.ShowDialog(this) != DialogResult.OK) return;
                OpenPackage(ofd.FileName);
            }
        }

        private void OnOpenFolder(object sender, EventArgs e)
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = "Select folder to scan for packages (recursive)";
                if (fbd.ShowDialog(this) != DialogResult.OK) return;
                ScanFolder(fbd.SelectedPath);
            }
        }

        private void ScanFolder(string folder)
        {
            _tree.Nodes.Clear();
            _list.Items.Clear();
            TreeNode root = new TreeNode(Path.GetFileName(folder), 3, 3);
            root.Tag = folder;
            ScanFolderRecursive(root, folder);
            _tree.Nodes.Add(root);
            root.Expand();
            _statusLabel.Text = "Scanned: " + folder;
            Tui.SetTitle("Folder: " + Path.GetFileName(folder));
        }

        private void ScanFolderRecursive(TreeNode parent, string folder)
        {
            try
            {
                string[] files = Directory.GetFiles(folder, "*.package");
                foreach (string f in files)
                {
                    TreeNode node = new TreeNode(Path.GetFileName(f), 0, 0);
                    node.Tag = f;
                    parent.Nodes.Add(node);
                }
                string[] worlds = Directory.GetFiles(folder, "*.world");
                foreach (string f in worlds)
                {
                    TreeNode node = new TreeNode(Path.GetFileName(f), 0, 0);
                    node.Tag = f;
                    parent.Nodes.Add(node);
                }
                string[] dirs = Directory.GetDirectories(folder);
                foreach (string d in dirs)
                {
                    TreeNode sub = new TreeNode(Path.GetFileName(d), 3, 3);
                    sub.Tag = d;
                    parent.Nodes.Add(sub);
                    ScanFolderRecursive(sub, d);
                }
            }
            catch (Exception ex)
            {
                Log.Debug("Scan error in " + folder + ": " + ex.Message);
            }
        }

        private void OpenPackage(string path)
        {
            try
            {
                CloseCurrentDecoder();
                Tui.SetTitle("Opening: " + Path.GetFileName(path));
                _statusLabel.Text = "Opening " + Path.GetFileName(path) + "...";

                _decoder = new DbpfDecoder(path);
                if (!_decoder.Open())
                {
                    Warn("Failed to open: " + path);
                    _decoder = null;
                    return;
                }

                _currentFile = path;
                SessionState.LastOpenedFile = path;
                StateManager.SaveState();

                BuildPackageTree();
                PopulateList();

                _statusLabel.Text = string.Format("{0} — {1} entries — DBPF v{2}",
                    Path.GetFileName(path), _decoder.Count, _decoder.Header.GetVersionString());
                Tui.SetTitle(Path.GetFileName(path) + " (" + _decoder.Count + " entries)");
            }
            catch (Exception ex)
            {
                Log.Error("OpenPackage: " + ex.Message);
                Warn("Error: " + ex.Message);
            }
        }

        private void BuildPackageTree()
        {
            _tree.Nodes.Clear();
            if (_decoder == null) return;

            TreeNode root = new TreeNode(Path.GetFileName(_currentFile), 0, 0);
            root.Tag = "root";

            // Group by resource type
            Dictionary<uint, TreeNode> typeNodes = new Dictionary<uint, TreeNode>();
            for (int i = 0; i < _decoder.Entries.Count; i++)
            {
                DbpfEntry entry = _decoder.Entries[i];
                uint type = entry.ResourceType;
                TreeNode typeNode;
                if (!typeNodes.TryGetValue(type, out typeNode))
                {
                    string typeName = entry.GetTypeName();
                    typeNode = new TreeNode(typeName, 3, 3);
                    typeNode.Tag = type;
                    typeNodes[type] = typeNode;
                    root.Nodes.Add(typeNode);
                }
            }

            _tree.Nodes.Add(root);
            root.Expand();
        }

        private void PopulateList()
        {
            PopulateList(null);
        }

        private void PopulateList(uint? filterType)
        {
            _list.Items.Clear();
            if (_decoder == null) return;

            for (int i = 0; i < _decoder.Entries.Count; i++)
            {
                DbpfEntry entry = _decoder.Entries[i];
                if (filterType.HasValue && entry.ResourceType != filterType.Value)
                    continue;

                string icon = entry.IsCompressed ? "compressed" : "resource";
                ListViewItem lvi = new ListViewItem(entry.Index.ToString(), icon);
                lvi.SubItems.Add(entry.GetTypeName());
                lvi.SubItems.Add(string.Format("0x{0:X8}", entry.ResourceGroup));
                lvi.SubItems.Add(entry.GetInstanceString());
                lvi.SubItems.Add(string.Format("0x{0:X8}", entry.Offset));
                lvi.SubItems.Add(Tui.FormatSize(entry.PackedSize));
                lvi.SubItems.Add(Tui.FormatSize(entry.MemSize));
                lvi.SubItems.Add(entry.IsCompressed ? "Yes" : "No");
                lvi.Tag = entry;
                _list.Items.Add(lvi);
            }
        }

        private void OnTreeSelect(object sender, TreeViewEventArgs e)
        {
            TreeNode node = e.Node;
            if (node == null) return;

            if (node.Tag is uint)
            {
                uint type = (uint)node.Tag;
                PopulateList(type);
                _statusLabel.Text = "Filtered: " + node.Text + " (" + _list.Items.Count + " entries)";
            }
            else if (node.Tag is string && (string)node.Tag == "root")
            {
                PopulateList(null);
                _statusLabel.Text = _decoder != null ? _decoder.Count + " entries total" : "";
            }
            else if (node.Tag is string)
            {
                // It's a file path from folder scan
                string path = (string)node.Tag;
                if (File.Exists(path))
                    OpenPackage(path);
            }
        }

        private void OnListActivate(object sender, EventArgs e)
        {
            if (_list.SelectedItems.Count == 0) return;
            OnViewHex(sender, e);
        }

        private void OnClosePackage(object sender, EventArgs e)
        {
            CloseCurrentDecoder();
            _tree.Nodes.Clear();
            _list.Items.Clear();
            _currentFile = null;
            _statusLabel.Text = "Closed.";
            Tui.SetTitle("Ready");
        }

        private void CloseCurrentDecoder()
        {
            try { if (_decoder != null) _decoder.Dispose(); } catch { }
            _decoder = null;
        }

        private void OnExtractSelected(object sender, EventArgs e)
        {
            if (_decoder == null || _list.SelectedItems.Count == 0) return;

            if (_list.SelectedItems.Count == 1)
            {
                DbpfEntry entry = _list.SelectedItems[0].Tag as DbpfEntry;
                if (entry == null) return;
                using (SaveFileDialog sfd = new SaveFileDialog())
                {
                    sfd.FileName = string.Format("{0}_{1}.bin",
                        entry.GetTypeName().Replace(" ", "_").Replace("(", "").Replace(")", ""),
                        entry.GetInstanceString().Replace(":", "_"));
                    if (sfd.ShowDialog(this) != DialogResult.OK) return;
                    try
                    {
                        _progressBar.Visible = true;
                        GuiProgress gp = new GuiProgress(_progressBar, _statusLabel);
                        _decoder.ExtractEntry(entry, sfd.FileName, gp);
                        _statusLabel.Text = "Extracted: " + Path.GetFileName(sfd.FileName);
                    }
                    catch (Exception ex) { Warn("Extract error: " + ex.Message); }
                    finally { _progressBar.Visible = false; _progressBar.Value = 0; }
                }
            }
            else
            {
                using (FolderBrowserDialog fbd = new FolderBrowserDialog())
                {
                    fbd.Description = "Extract " + _list.SelectedItems.Count + " entries to...";
                    if (fbd.ShowDialog(this) != DialogResult.OK) return;
                    try
                    {
                        _progressBar.Visible = true;
                        GuiProgress gp = new GuiProgress(_progressBar, _statusLabel);
                        int count = 0;
                        foreach (ListViewItem lvi in _list.SelectedItems)
                        {
                            DbpfEntry entry = lvi.Tag as DbpfEntry;
                            if (entry == null) continue;
                            string name = string.Format("{0:D4}_{1}_{2}.bin",
                                entry.Index,
                                entry.GetTypeName().Replace(" ", "_").Replace("(", "").Replace(")", ""),
                                entry.GetInstanceString().Replace(":", "_"));
                            string dest = Path.Combine(fbd.SelectedPath, name);
                            _decoder.ExtractEntry(entry, dest, gp);
                            count++;
                        }
                        _statusLabel.Text = "Extracted " + count + " entries.";
                    }
                    catch (Exception ex) { Warn("Extract error: " + ex.Message); }
                    finally { _progressBar.Visible = false; _progressBar.Value = 0; }
                }
            }
        }

        private void OnExtractAll(object sender, EventArgs e)
        {
            if (_decoder == null) return;
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = "Extract ALL entries to...";
                if (fbd.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    _progressBar.Visible = true;
                    GuiProgress gp = new GuiProgress(_progressBar, _statusLabel);
                    for (int i = 0; i < _decoder.Entries.Count; i++)
                    {
                        DbpfEntry entry = _decoder.Entries[i];
                        string name = string.Format("{0:D4}_{1}_{2}.bin",
                            entry.Index,
                            entry.GetTypeName().Replace(" ", "_").Replace("(", "").Replace(")", ""),
                            entry.GetInstanceString().Replace(":", "_"));
                        string dest = Path.Combine(fbd.SelectedPath, name);
                        _decoder.ExtractEntry(entry, dest, gp);
                        gp.Report((i + 1) * 100 / _decoder.Entries.Count, i + 1, _decoder.Entries.Count);
                    }
                    _statusLabel.Text = "Extracted all " + _decoder.Entries.Count + " entries.";
                    Log.Ok("Extract all complete.");
                }
                catch (Exception ex) { Warn("Extract all error: " + ex.Message); }
                finally { _progressBar.Visible = false; _progressBar.Value = 0; }
            }
        }

        private void OnSearchType(object sender, EventArgs e)
        {
            using (InputDialog dlg = new InputDialog("Search", "Resource Type (hex, e.g. 0x0333406C):", "0x"))
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                string input = dlg.InputValue.Trim();
                try
                {
                    uint type;
                    if (input.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                        type = uint.Parse(input.Substring(2), NumberStyles.HexNumber);
                    else
                        type = uint.Parse(input, NumberStyles.HexNumber);
                    PopulateList(type);
                    _statusLabel.Text = "Search: 0x" + type.ToString("X8") + " — " + _list.Items.Count + " found";
                }
                catch { Warn("Invalid hex value."); }
            }
        }

        private void OnViewHex(object sender, EventArgs e)
        {
            if (_decoder == null || _list.SelectedItems.Count == 0) return;
            DbpfEntry entry = _list.SelectedItems[0].Tag as DbpfEntry;
            if (entry == null) return;

            byte[] data = _decoder.ReadEntryData(entry);
            if (data == null || data.Length == 0) { Warn("No data."); return; }

            int showLen = Math.Min(256, data.Length);
            StringBuilder sb = new StringBuilder();
            sb.AppendLine(string.Format("Entry {0}: {1} | {2}", entry.Index, entry.GetTypeName(), entry.GetInstanceString()));
            sb.AppendLine(string.Format("Size: {0} bytes | Compressed: {1}", data.Length, entry.IsCompressed));
            sb.AppendLine(new string('-', 72));

            for (int i = 0; i < showLen; i += 16)
            {
                sb.Append(string.Format("{0:X8}  ", i));
                for (int j = 0; j < 16; j++)
                {
                    if (i + j < showLen)
                        sb.Append(string.Format("{0:X2} ", data[i + j]));
                    else
                        sb.Append("   ");
                    if (j == 7) sb.Append(" ");
                }
                sb.Append(" |");
                for (int j = 0; j < 16 && i + j < showLen; j++)
                {
                    byte c = data[i + j];
                    sb.Append(c >= 32 && c < 127 ? (char)c : '.');
                }
                sb.AppendLine("|");
            }

            using (Form hexForm = new Form())
            {
                hexForm.Text = "Hex View — Entry " + entry.Index;
                hexForm.Size = new Size(700, 500);
                hexForm.StartPosition = FormStartPosition.CenterParent;
                TextBox tb = new TextBox();
                tb.Multiline = true;
                tb.ReadOnly = true;
                tb.ScrollBars = ScrollBars.Both;
                tb.Dock = DockStyle.Fill;
                tb.Font = new Font("Consolas", 9);
                tb.WordWrap = false;
                tb.Text = sb.ToString();
                hexForm.Controls.Add(tb);
                hexForm.ShowDialog(this);
            }
        }

        private void OnCopyInstance(object sender, EventArgs e)
        {
            if (_list.SelectedItems.Count == 0) return;
            DbpfEntry entry = _list.SelectedItems[0].Tag as DbpfEntry;
            if (entry == null) return;
            try { Clipboard.SetText(entry.GetInstanceString()); } catch { }
        }

        private void ShowAbout()
        {
            MessageBox.Show(this,
                "EA Package Browser v1.0\n\n" +
                "DBPF archive browser for EA/Maxis games:\n" +
                "• The Sims 2/3/4\n• SimCity 4/2013\n• Spore\n\n" +
                "Supports DBPF v1.0, v1.1, v2.0\n" +
                "Fault-tolerant: handles corrupted packages\n" +
                "QFS/RefPack decompression\n\n" +
                "No external dependencies.",
                "About", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void Warn(string msg)
        {
            Log.Warn(msg);
            MessageBox.Show(this, msg, "Warning", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            CloseCurrentDecoder();
            base.OnFormClosing(e);
        }
    }

    internal sealed class InputDialog : Form
    {
        private TextBox _textBox;
        public string InputValue { get { return _textBox.Text.Trim(); } }

        public InputDialog(string title, string label, string defaultValue)
        {
            Text = title;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            Size = new Size(380, 130);
            ShowInTaskbar = false;

            Label lbl = new Label();
            lbl.Text = label;
            lbl.Location = new Point(12, 15);
            lbl.AutoSize = true;

            _textBox = new TextBox();
            _textBox.Text = defaultValue;
            _textBox.Location = new Point(12, 38);
            _textBox.Width = 340;

            Button ok = new Button();
            ok.Text = "OK";
            ok.DialogResult = DialogResult.OK;
            ok.Location = new Point(180, 72);
            ok.Width = 75;

            Button cancel = new Button();
            cancel.Text = "Cancel";
            cancel.DialogResult = DialogResult.Cancel;
            cancel.Location = new Point(265, 72);
            cancel.Width = 75;

            Controls.Add(lbl);
            Controls.Add(_textBox);
            Controls.Add(ok);
            Controls.Add(cancel);
            AcceptButton = ok;
            CancelButton = cancel;
        }
    }

    // ========================================================================
    //  13. CONSOLE MODE (TUI)
    // ========================================================================
    internal static class ConsoleMode
    {
        public static void Run(string[] args)
        {
            Tui.SetTitle("Console Mode");
            Tui.Header("EA Package Browser — Console Mode");
            Console.WriteLine();

            string action = null;
            string source = null;
            string dest = null;
            bool recursive = false;
            string typeFilter = null;

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant();
                if (a == "--extract" || a == "-x") action = "extract";
                else if (a == "--list" || a == "-l") action = "list";
                else if (a == "--info" || a == "-n") action = "info";
                else if (a == "--source" || a == "-s") { if (i + 1 < args.Length) source = args[++i]; }
                else if (a == "--dest" || a == "-d") { if (i + 1 < args.Length) dest = args[++i]; }
                else if (a == "--recursive" || a == "-r") recursive = true;
                else if (a == "--type" || a == "-t") { if (i + 1 < args.Length) typeFilter = args[++i]; }
            }

            if (action == null)
            {
                InteractiveMenu();
                return;
            }

            if (source == null)
            {
                Log.Error("No source specified. Use --source <path>");
                return;
            }

            if (recursive && Directory.Exists(source))
            {
                ProcessFolderRecursive(source, action, dest, typeFilter);
                return;
            }

            if (!File.Exists(source))
            {
                Log.Error("File not found: " + source);
                return;
            }

            ProcessFile(source, action, dest, typeFilter);
        }

        private static void ProcessFolderRecursive(string folder, string action, string dest, string typeFilter)
        {
            Log.Info("Scanning folder recursively: " + folder);
            string[] packages = Directory.GetFiles(folder, "*.package", SearchOption.AllDirectories);
            string[] worlds = Directory.GetFiles(folder, "*.world", SearchOption.AllDirectories);
            string[] dbcs = Directory.GetFiles(folder, "*.dbc", SearchOption.AllDirectories);

            List<string> allFiles = new List<string>();
            allFiles.AddRange(packages);
            allFiles.AddRange(worlds);
            allFiles.AddRange(dbcs);

            Log.Info("Found " + allFiles.Count + " package files.");
            ConsoleProgress cp = new ConsoleProgress("Processing");

            for (int i = 0; i < allFiles.Count; i++)
            {
                cp.Report((i + 1) * 100 / allFiles.Count, i + 1, allFiles.Count);
                ProcessFile(allFiles[i], action, dest, typeFilter);
            }
            Console.WriteLine();
            Log.Ok("Batch processing complete.");
        }

        private static void ProcessFile(string path, string action, string dest, string typeFilter)
        {
            DbpfDecoder decoder = new DbpfDecoder(path);
            try
            {
                if (!decoder.Open())
                {
                    Log.Warn("Skipping (cannot open): " + path);
                    return;
                }

                if (action == "info")
                {
                    PrintPackageInfo(decoder);
                }
                else if (action == "list")
                {
                    ListEntries(decoder, typeFilter);
                }
                else if (action == "extract")
                {
                    if (string.IsNullOrEmpty(dest))
                        dest = Path.Combine(Environment.CurrentDirectory, "extracted");
                    ExtractEntries(decoder, dest, typeFilter);
                }
            }
            catch (Exception ex)
            {
                Log.Error("Error processing " + path + ": " + ex.Message);
            }
            finally
            {
                decoder.Dispose();
            }
        }

        private static void PrintPackageInfo(DbpfDecoder decoder)
        {
            DbpfHeader h = decoder.Header;
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("  Package: " + Path.GetFileName(decoder.FilePath));
            Console.ResetColor();
            Console.WriteLine("  Magic:       {0} (0x{1:X8})", h.GetMagicString(), h.Magic);
            Console.WriteLine("  Version:     {0}", h.GetVersionString());
            Console.WriteLine("  Entries:     {0}", h.IndexEntryCount);
            Console.WriteLine("  Index Size:  {0} bytes", h.IndexSize);
            Console.WriteLine("  Index Offset: 0x{0:X8}", h.IsVersion2 ? h.IndexOffset : h.IndexFirstEntry);
            Console.WriteLine("  Encrypted:   {0}", h.IsEncrypted);
            Console.WriteLine("  File Size:   {0}", Tui.FormatSize(new FileInfo(decoder.FilePath).Length));

            // Type summary
            Dictionary<uint, int> typeCounts = new Dictionary<uint, int>();
            for (int i = 0; i < decoder.Entries.Count; i++)
            {
                uint t = decoder.Entries[i].ResourceType;
                if (typeCounts.ContainsKey(t)) typeCounts[t]++;
                else typeCounts[t] = 1;
            }
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("  Resource Types ({0} unique):", typeCounts.Count);
            Console.ResetColor();
            foreach (KeyValuePair<uint, int> kv in typeCounts)
            {
                Console.WriteLine("    0x{0:X8} ({1,-20}) x{2}", kv.Key, ResourceTypeNames.GetName(kv.Key), kv.Value);
            }
            Console.WriteLine();
        }

        private static void ListEntries(DbpfDecoder decoder, string typeFilter)
        {
            uint? filterType = ParseTypeFilter(typeFilter);

            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("  {0,-5} {1,-22} {2,-10} {3,-19} {4,-10} {5,-8} {6,-4}",
                "Idx", "Type", "Group", "Instance", "Offset", "Size", "Cmp");
            Console.WriteLine("  " + new string('-', 82));
            Console.ResetColor();

            int shown = 0;
            for (int i = 0; i < decoder.Entries.Count; i++)
            {
                DbpfEntry e = decoder.Entries[i];
                if (filterType.HasValue && e.ResourceType != filterType.Value) continue;

                ConsoleColor c = e.IsCompressed ? ConsoleColor.Yellow : ConsoleColor.White;
                Console.ForegroundColor = c;
                Console.WriteLine("  {0,-5} {1,-22} 0x{2:X8} {3,-19} 0x{4:X8} {5,-8} {6,-4}",
                    e.Index,
                    Truncate(e.GetTypeName(), 22),
                    e.ResourceGroup,
                    e.GetInstanceString(),
                    e.Offset,
                    Tui.FormatSize(e.PackedSize),
                    e.IsCompressed ? "Y" : "N");
                shown++;
            }
            Console.ResetColor();
            Console.WriteLine();
            Log.Info("Listed " + shown + " entries.");
        }

        private static void ExtractEntries(DbpfDecoder decoder, string destDir, string typeFilter)
        {
            uint? filterType = ParseTypeFilter(typeFilter);
            if (!Directory.Exists(destDir))
                Directory.CreateDirectory(destDir);

            ConsoleProgress cp = new ConsoleProgress("Extract");
            int count = 0;
            int total = decoder.Entries.Count;

            for (int i = 0; i < decoder.Entries.Count; i++)
            {
                DbpfEntry e = decoder.Entries[i];
                if (filterType.HasValue && e.ResourceType != filterType.Value) continue;

                string name = string.Format("{0:D4}_{1}_{2}.bin",
                    e.Index,
                    e.GetTypeName().Replace(" ", "_").Replace("(", "").Replace(")", "").Replace("/", "_"),
                    e.GetInstanceString().Replace(":", "_"));
                string destPath = Path.Combine(destDir, name);

                try
                {
                    decoder.ExtractEntry(e, destPath, null);
                    count++;
                }
                catch (Exception ex)
                {
                    Log.Warn("Extract failed for entry " + e.Index + ": " + ex.Message);
                }
                cp.Report((i + 1) * 100 / total, i + 1, total);
            }
            Console.WriteLine();
            Log.Ok("Extracted " + count + " entries to " + destDir);
        }

        private static uint? ParseTypeFilter(string typeFilter)
        {
            if (string.IsNullOrEmpty(typeFilter)) return null;
            try
            {
                string s = typeFilter.Trim();
                if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                    s = s.Substring(2);
                return uint.Parse(s, NumberStyles.HexNumber);
            }
            catch { return null; }
        }

        private static string Truncate(string s, int maxLen)
        {
            if (s == null) return "";
            return s.Length <= maxLen ? s : s.Substring(0, maxLen - 2) + "..";
        }

        private static void InteractiveMenu()
        {
            while (true)
            {
                int sel = Tui.ShowMenu("EA Package Browser", new string[]
                {
                    "Open package file",
                    "Scan folder (recursive)",
                    "Package info",
                    "List entries",
                    "Extract all entries",
                    "Exit"
                });

                if (sel < 0 || sel == 5) break;

                try
                {
                    if (sel == 0)
                    {
                        string path = Tui.Prompt("Package file path");
                        if (string.IsNullOrEmpty(path) || !File.Exists(path))
                        {
                            Log.Warn("File not found.");
                            continue;
                        }
                        DbpfDecoder dec = new DbpfDecoder(path);
                        if (dec.Open())
                        {
                            PrintPackageInfo(dec);
                            ListEntries(dec, null);
                            dec.Dispose();
                        }
                    }
                    else if (sel == 1)
                    {
                        string folder = Tui.Prompt("Folder path");
                        if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder))
                        {
                            Log.Warn("Folder not found.");
                            continue;
                        }
                        ProcessFolderRecursive(folder, "info", null, null);
                    }
                    else if (sel == 2)
                    {
                        string path = Tui.Prompt("Package file path");
                        if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
                        DbpfDecoder dec = new DbpfDecoder(path);
                        if (dec.Open()) { PrintPackageInfo(dec); dec.Dispose(); }
                    }
                    else if (sel == 3)
                    {
                        string path = Tui.Prompt("Package file path");
                        if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
                        string tf = Tui.Prompt("Type filter (hex, empty=all)");
                        DbpfDecoder dec = new DbpfDecoder(path);
                        if (dec.Open()) { ListEntries(dec, tf); dec.Dispose(); }
                    }
                    else if (sel == 4)
                    {
                        string path = Tui.Prompt("Package file path");
                        if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
                        string dest = Tui.Prompt("Destination folder");
                        if (string.IsNullOrEmpty(dest))
                            dest = Path.Combine(Environment.CurrentDirectory, "extracted");
                        DbpfDecoder dec = new DbpfDecoder(path);
                        if (dec.Open()) { ExtractEntries(dec, dest, null); dec.Dispose(); }
                    }
                }
                catch (Exception ex)
                {
                    Log.Error("Menu action error: " + ex.Message);
                }

                Console.WriteLine();
                Console.Write("  Press any key to continue...");
                Console.ReadKey(true);
            }
        }
    }

    // ========================================================================
    //  14. PROGRAM ENTRY POINT
    // ========================================================================
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            Log.Init();
            Log.Info("=== EA Package Browser v1.0 ===");
            Log.Info("Runtime: " + Environment.Version);
            Log.Info("OS: " + Environment.OSVersion);

            StateManager.Init();
            StateManager.LoadState();

            bool guiMode = false;
            bool consoleMode = false;
            bool showHelp = false;

            foreach (string a in args)
            {
                string la = a.ToLowerInvariant();
                if (la == "--gui" || la == "-g") guiMode = true;
                else if (la == "--console" || la == "-c") consoleMode = true;
                else if (la == "--help" || la == "-h" || la == "/?" || la == "-?") showHelp = true;
            }

            if (showHelp)
            {
                PrintHelp();
                StateManager.Shutdown();
                Log.Shutdown();
                return;
            }

            // Determine mode
            if (!consoleMode && !guiMode)
            {
                foreach (string a in args)
                {
                    string la = a.ToLowerInvariant();
                    if (la == "--extract" || la == "-x" || la == "--list" || la == "-l" || la == "--info" || la == "-n")
                    {
                        consoleMode = true;
                        break;
                    }
                }
            }

            if (consoleMode)
            {
                SessionState.ConsoleMode = true;
                ConsoleMode.Run(args);
            }
            else
            {
                SessionState.ConsoleMode = false;
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Log.Info("Starting GUI...");
                Tui.SetTitle("GUI");
                Application.Run(new MainForm());
            }

            StateManager.Shutdown();
            Log.Info("Exiting.");
            Log.Shutdown();
        }

        private static void PrintHelp()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine();
            Console.WriteLine("  EA Package Browser v1.0");
            Console.WriteLine("  =======================");
            Console.ResetColor();
            Console.WriteLine();
            Console.WriteLine("  USAGE:");
            Console.WriteLine("    EAPackageBrowser.exe [options]");
            Console.WriteLine();
            Console.WriteLine("  MODES:");
            Console.WriteLine("    --gui, -g            Launch WinForms GUI (default)");
            Console.WriteLine("    --console, -c        Launch console TUI mode");
            Console.WriteLine();
            Console.WriteLine("  CONSOLE ACTIONS:");
            Console.WriteLine("    --list, -l           List package entries");
            Console.WriteLine("    --info, -n           Show package header info");
            Console.WriteLine("    --extract, -x        Extract entries from package");
            Console.WriteLine();
            Console.WriteLine("  OPTIONS:");
            Console.WriteLine("    --source, -s <path>  Source package file or folder");
            Console.WriteLine("    --dest, -d <path>    Destination path for extraction");
            Console.WriteLine("    --type, -t <hex>     Filter by resource type (e.g. 0x0333406C)");
            Console.WriteLine("    --recursive, -r      Process folder recursively");
            Console.WriteLine("    --help, -h, /?       Show this help");
            Console.WriteLine();
            Console.WriteLine("  EXAMPLES:");
            Console.WriteLine("    EAPackageBrowser.exe --gui");
            Console.WriteLine("    EAPackageBrowser.exe -c -n -s \"C:\\Game\\FullBuild0.package\"");
            Console.WriteLine("    EAPackageBrowser.exe -c -l -s test.package -t 0x0333406C");
            Console.WriteLine("    EAPackageBrowser.exe -c -x -s test.package -d C:\\output");
            Console.WriteLine("    EAPackageBrowser.exe -c -l -r -s \"C:\\Game\\Packages\"");
            Console.WriteLine();
            Console.WriteLine("  SUPPORTED FORMATS:");
            Console.WriteLine("    *.package  General DBPF resource collection");
            Console.WriteLine("    *.world    World resources (Sims 3)");
            Console.WriteLine("    *.dbc      DBPF archive collection");
            Console.WriteLine();
            Console.WriteLine("  SUPPORTED GAMES:");
            Console.WriteLine("    The Sims 2, The Sims 3, The Sims 4");
            Console.WriteLine("    SimCity 4, SimCity 2013");
            Console.WriteLine("    Spore, MySims");
            Console.WriteLine();
            Console.WriteLine("  DBPF VERSIONS: 1.0, 1.1, 2.0, 3.0 (partial)");
            Console.WriteLine("  COMPRESSION: QFS/RefPack (0x10FB)");
            Console.WriteLine();
        }
    }
}