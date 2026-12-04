using System.Globalization;
using System.Security;
using System.Text;

namespace AbsoluteSinere.Qr;

/// <summary>QR error-correction level.</summary>
public enum QrEcc { Low, Medium, Quartile, High }

/// <summary>
/// In-house QR Code Model 2 encoder (ISO/IEC 18004), byte mode (UTF-8), versions 1-40, all four ECC levels,
/// Reed-Solomon over GF(256)/0x11D, automatic mask selection by the standard penalty rules.
/// </summary>
public sealed class QrCode
{
    // Indexed [ecc ordinal][version]; ecc order = Low, Medium, Quartile, High.
    private static readonly sbyte[][] EccCodewordsPerBlock =
    [
        [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
        [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
        [-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
        [-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    ];

    private static readonly sbyte[][] NumErrorCorrectionBlocks =
    [
        [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
        [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
        [-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
        [-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
    ];

    private const int PenaltyN1 = 3, PenaltyN2 = 3, PenaltyN3 = 40, PenaltyN4 = 10;

    private readonly bool[,] _modules;    // [y, x]
    private readonly bool[,] _isFunction; // [y, x]

    /// <summary>Symbol version (1-40).</summary>
    public int Version { get; }
    /// <summary>Width/height in modules (17 + 4|version).</summary>
    public int Size { get; }
    /// <summary>Error-correction level.</summary>
    public QrEcc Ecc { get; }
    /// <summary>Applied data mask (0-7).</summary>
    public int Mask { get; }

    /// <summary>True when the module at column <paramref name="x"/>, row <paramref name="y"/> is dark.</summary>
    public bool this[int x, int y] => x >= 0 && x < Size && y >= 0 && y < Size && _modules[y, x];

    private QrCode(int version, QrEcc ecc, byte[] dataCodewords, int? forceMask)
    {
        Version = version;
        Ecc = ecc;
        Size = version * 4 + 17;
        _modules = new bool[Size, Size];
        _isFunction = new bool[Size, Size];

        DrawFunctionPatterns();
        var all = AddEccAndInterleave(dataCodewords);
        DrawCodewords(all);

        var mask = forceMask ?? -1;
        if (mask < 0)
        {
            var minPenalty = int.MaxValue;
            for (var m = 0; m < 8; m++)
            {
                ApplyMask(m);
                DrawFormatBits(m);
                var penalty = PenaltyScore();
                if (penalty < minPenalty) { mask = m; minPenalty = penalty; }
                ApplyMask(m); // XOR undo
            }
        }
        Mask = mask;
        ApplyMask(mask);
        DrawFormatBits(mask);
    }

    /// <summary>Encodes text (UTF-8, byte mode) using the smallest version that fits.</summary>
    /// <exception cref="ArgumentException">The data exceeds version 40 capacity at the requested level.</exception>
    public static QrCode Encode(string text, QrEcc ecc = QrEcc.Medium, int? forceMask = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (forceMask is < 0 or > 7) throw new ArgumentOutOfRangeException(nameof(forceMask));
        var data = Encoding.UTF8.GetBytes(text);
        for (var version = 1; version <= 40; version++)
        {
            var capacityBits = NumDataCodewords(version, ecc) * 8;
            var usedBits = 4 + CharCountBits(version) + data.Length * 8;
            if (data.Length < (1 << CharCountBits(version)) && usedBits <= capacityBits)
                return new QrCode(version, ecc, BuildDataCodewords(data, version, ecc), forceMask);
        }
        throw new ArgumentException("Data too long for a QR code.", nameof(text));
    }

    /// <summary>Encodes text at a specific version (for testing); throws if it does not fit.</summary>
    public static QrCode EncodeAtVersion(string text, int version, QrEcc ecc, int? forceMask = null)
    {
        if (version is < 1 or > 40) throw new ArgumentOutOfRangeException(nameof(version));
        var data = Encoding.UTF8.GetBytes(text);
        if (4 + CharCountBits(version) + data.Length * 8 > NumDataCodewords(version, ecc) * 8) throw new ArgumentException("Data does not fit.", nameof(text));
        return new QrCode(version, ecc, BuildDataCodewords(data, version, ecc), forceMask);
    }

    /// <summary>Renders an accessible SVG (single path of dark modules on a white quiet zone).</summary>
    public string ToSvg(int border = 4, string? title = null)
    {
        if (border < 0) throw new ArgumentOutOfRangeException(nameof(border));
        var dim = Size + border * 2;
        var sb = new StringBuilder(Size * Size * 4);
        sb.Append(CultureInfo.InvariantCulture, $"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" shape-rendering=\"crispEdges\" role=\"img\"");
        sb.Append(title is null ? " aria-hidden=\"true\">" : ">");
        if (title is not null) sb.Append("<title>").Append(SecurityElement.Escape(title)).Append("</title>");
        sb.Append(CultureInfo.InvariantCulture, $"<rect width=\"{dim}\" height=\"{dim}\" fill=\"#FFFFFF\"/><path fill=\"#000000\" d=\"");
        for (var y = 0; y < Size; y++)
        {
            for (var x = 0; x < Size; x++)
            {
                if (_modules[y, x]) sb.Append(CultureInfo.InvariantCulture, $"M{x + border},{y + border}h1v1h-1z");
            }
        }
        sb.Append("\"/></svg>");
        return sb.ToString();
    }

    // ---- Data encoding ----

    internal static int CharCountBits(int version) => version <= 9 ? 8 : 16;

    internal static int NumRawDataModules(int version)
    {
        var result = (16 * version + 128) * version + 64;
        if (version >= 2)
        {
            var numAlign = version / 7 + 2;
            result -= (25 * numAlign - 10) * numAlign - 55;
            if (version >= 7) result -= 36;
        }
        return result;
    }

    internal static int NumDataCodewords(int version, QrEcc ecc) =>
        NumRawDataModules(version) / 8 - EccCodewordsPerBlock[(int)ecc][version] * NumErrorCorrectionBlocks[(int)ecc][version];

    private static byte[] BuildDataCodewords(byte[] data, int version, QrEcc ecc)
    {
        var capacity = NumDataCodewords(version, ecc);
        var bits = new BitBuffer(capacity * 8);
        bits.Append(0b0100, 4); // byte mode
        bits.Append(data.Length, CharCountBits(version));
        foreach (var b in data) bits.Append(b, 8);
        bits.Append(0, Math.Min(4, capacity * 8 - bits.Length)); // terminator
        bits.Append(0, (8 - bits.Length % 8) % 8);
        var result = bits.ToBytes();
        var padded = new byte[capacity];
        Array.Copy(result, padded, result.Length);
        for (int i = result.Length, k = 0; i < capacity; i++, k++) padded[i] = (byte)(k % 2 == 0 ? 0xEC : 0x11);
        return padded;
    }

    private byte[] AddEccAndInterleave(byte[] data)
    {
        var numBlocks = NumErrorCorrectionBlocks[(int)Ecc][Version];
        var blockEccLen = EccCodewordsPerBlock[(int)Ecc][Version];
        var rawCodewords = NumRawDataModules(Version) / 8;
        var numShortBlocks = numBlocks - rawCodewords % numBlocks;
        var shortBlockLen = rawCodewords / numBlocks;

        var divisor = ReedSolomonComputeDivisor(blockEccLen);
        var blocks = new byte[numBlocks][];
        for (int i = 0, k = 0; i < numBlocks; i++)
        {
            var datLen = shortBlockLen - blockEccLen + (i < numShortBlocks ? 0 : 1);
            var dat = data.AsSpan(k, datLen);
            k += datLen;
            var ecc = ReedSolomonComputeRemainder(dat, divisor);
            var block = new byte[shortBlockLen + 1];
            dat.CopyTo(block);
            // Short blocks leave a padding gap at index datLen (skipped during interleaving).
            ecc.CopyTo(block, shortBlockLen + 1 - blockEccLen);
            blocks[i] = block;
        }

        var result = new byte[rawCodewords];
        var n = 0;
        for (var i = 0; i < shortBlockLen + 1; i++)
        {
            for (var j = 0; j < numBlocks; j++)
            {
                if (i != shortBlockLen - blockEccLen || j >= numShortBlocks) result[n++] = blocks[j][i];
            }
        }
        return result;
    }

    internal static byte[] ReedSolomonComputeDivisor(int degree)
    {
        var result = new byte[degree];
        result[degree - 1] = 1;
        var root = 1;
        for (var i = 0; i < degree; i++)
        {
            for (var j = 0; j < result.Length; j++)
            {
                result[j] = ReedSolomonMultiply(result[j], root);
                if (j + 1 < result.Length) result[j] ^= result[j + 1];
            }
            root = ReedSolomonMultiply(root, 0x02);
        }
        return result;
    }

    internal static byte[] ReedSolomonComputeRemainder(ReadOnlySpan<byte> data, byte[] divisor)
    {
        var result = new byte[divisor.Length];
        foreach (var b in data)
        {
            var factor = b ^ result[0];
            Array.Copy(result, 1, result, 0, result.Length - 1);
            result[^1] = 0;
            for (var i = 0; i < result.Length; i++) result[i] ^= ReedSolomonMultiply(divisor[i], factor);
        }
        return result;
    }

    internal static byte ReedSolomonMultiply(int x, int y)
    {
        var z = 0;
        for (var i = 7; i >= 0; i--)
        {
            z = (z << 1) ^ ((z >> 7) * 0x11D);
            z ^= ((y >> i) & 1) * x;
        }
        return (byte)z;
    }

    // ---- Function patterns ----

    private void DrawFunctionPatterns()
    {
        for (var i = 0; i < Size; i++)
        {
            SetFunction(6, i, i % 2 == 0);
            SetFunction(i, 6, i % 2 == 0);
        }
        DrawFinderPattern(3, 3);
        DrawFinderPattern(Size - 4, 3);
        DrawFinderPattern(3, Size - 4);

        var pos = AlignmentPatternPositions(Version);
        var numAlign = pos.Length;
        for (var i = 0; i < numAlign; i++)
        {
            for (var j = 0; j < numAlign; j++)
            {
                if ((i == 0 && j == 0) || (i == 0 && j == numAlign - 1) || (i == numAlign - 1 && j == 0)) continue;
                DrawAlignmentPattern(pos[i], pos[j]);
            }
        }
        DrawFormatBits(0); // reserve; overwritten after masking
        DrawVersion();
    }

    internal static int[] AlignmentPatternPositions(int version)
    {
        if (version == 1) return [];
        var numAlign = version / 7 + 2;
        var step = (version * 8 + numAlign * 3 + 5) / (numAlign * 4 - 4) * 2;
        var result = new int[numAlign];
        result[0] = 6;
        for (int i = numAlign - 1, pos = version * 4 + 17 - 7; i >= 1; i--, pos -= step) result[i] = pos;
        return result;
    }

    internal static int FormatBits(QrEcc ecc, int mask)
    {
        var eccBits = ecc switch { QrEcc.Low => 1, QrEcc.Medium => 0, QrEcc.Quartile => 3, _ => 2 };
        var data = (eccBits << 3) | mask;
        var rem = data;
        for (var i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        return ((data << 10) | rem) ^ 0x5412;
    }

    private void DrawFormatBits(int mask)
    {
        var bits = FormatBits(Ecc, mask);
        for (var i = 0; i <= 5; i++) SetFunction(8, i, GetBit(bits, i));
        SetFunction(8, 7, GetBit(bits, 6));
        SetFunction(8, 8, GetBit(bits, 7));
        SetFunction(7, 8, GetBit(bits, 8));
        for (var i = 9; i < 15; i++) SetFunction(14 - i, 8, GetBit(bits, i));

        for (var i = 0; i < 8; i++) SetFunction(Size - 1 - i, 8, GetBit(bits, i));
        for (var i = 8; i < 15; i++) SetFunction(8, Size - 15 + i, GetBit(bits, i));
        SetFunction(8, Size - 8, true); // dark module
    }

    private void DrawVersion()
    {
        if (Version < 7) return;
        var rem = Version;
        for (var i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        var bits = (Version << 12) | rem;
        for (var i = 0; i < 18; i++)
        {
            var bit = GetBit(bits, i);
            var a = Size - 11 + i % 3;
            var b = i / 3;
            SetFunction(a, b, bit);
            SetFunction(b, a, bit);
        }
    }

    private void DrawFinderPattern(int x, int y)
    {
        for (var dy = -4; dy <= 4; dy++)
        {
            for (var dx = -4; dx <= 4; dx++)
            {
                var dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                int xx = x + dx, yy = y + dy;
                if (xx >= 0 && xx < Size && yy >= 0 && yy < Size) SetFunction(xx, yy, dist != 2 && dist != 4);
            }
        }
    }

    private void DrawAlignmentPattern(int x, int y)
    {
        for (var dy = -2; dy <= 2; dy++)
            for (var dx = -2; dx <= 2; dx++)
                SetFunction(x + dx, y + dy, Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1);
    }

    private void SetFunction(int x, int y, bool dark)
    {
        _modules[y, x] = dark;
        _isFunction[y, x] = true;
    }

    // ---- Codewords and masking ----

    private void DrawCodewords(byte[] data)
    {
        var i = 0;
        for (var right = Size - 1; right >= 1; right -= 2)
        {
            if (right == 6) right = 5;
            for (var vert = 0; vert < Size; vert++)
            {
                for (var j = 0; j < 2; j++)
                {
                    var x = right - j;
                    var upward = ((right + 1) & 2) == 0;
                    var y = upward ? Size - 1 - vert : vert;
                    if (!_isFunction[y, x] && i < data.Length * 8)
                    {
                        _modules[y, x] = GetBit(data[i >> 3], 7 - (i & 7));
                        i++;
                    }
                }
            }
        }
    }

    private void ApplyMask(int mask)
    {
        for (var y = 0; y < Size; y++)
        {
            for (var x = 0; x < Size; x++)
            {
                var invert = mask switch
                {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                if (invert && !_isFunction[y, x]) _modules[y, x] = !_modules[y, x];
            }
        }
    }

    private int PenaltyScore()
    {
        var result = 0;
        Span<int> runHistory = stackalloc int[7];

        for (var y = 0; y < Size; y++)
        {
            var runColor = false;
            var runX = 0;
            runHistory.Clear();
            for (var x = 0; x < Size; x++)
            {
                if (_modules[y, x] == runColor)
                {
                    runX++;
                    if (runX == 5) result += PenaltyN1;
                    else if (runX > 5) result++;
                }
                else
                {
                    FinderPenaltyAddHistory(runX, runHistory);
                    if (!runColor) result += FinderPenaltyCountPatterns(runHistory) * PenaltyN3;
                    runColor = _modules[y, x];
                    runX = 1;
                }
            }
            result += FinderPenaltyTerminateAndCount(runColor, runX, runHistory) * PenaltyN3;
        }

        for (var x = 0; x < Size; x++)
        {
            var runColor = false;
            var runY = 0;
            runHistory.Clear();
            for (var y = 0; y < Size; y++)
            {
                if (_modules[y, x] == runColor)
                {
                    runY++;
                    if (runY == 5) result += PenaltyN1;
                    else if (runY > 5) result++;
                }
                else
                {
                    FinderPenaltyAddHistory(runY, runHistory);
                    if (!runColor) result += FinderPenaltyCountPatterns(runHistory) * PenaltyN3;
                    runColor = _modules[y, x];
                    runY = 1;
                }
            }
            result += FinderPenaltyTerminateAndCount(runColor, runY, runHistory) * PenaltyN3;
        }

        for (var y = 0; y < Size - 1; y++)
        {
            for (var x = 0; x < Size - 1; x++)
            {
                var c = _modules[y, x];
                if (c == _modules[y, x + 1] && c == _modules[y + 1, x] && c == _modules[y + 1, x + 1]) result += PenaltyN2;
            }
        }

        var dark = 0;
        foreach (var m in _modules) if (m) dark++;
        var total = Size * Size;
        var k = (Math.Abs(dark * 20 - total * 10) + total - 1) / total - 1;
        result += k * PenaltyN4;
        return result;
    }

    private int FinderPenaltyCountPatterns(ReadOnlySpan<int> h)
    {
        var n = h[1];
        var core = n > 0 && h[2] == n && h[3] == n * 3 && h[4] == n && h[5] == n;
        return (core && h[0] >= n * 4 && h[6] >= n ? 1 : 0) + (core && h[6] >= n * 4 && h[0] >= n ? 1 : 0);
    }

    private int FinderPenaltyTerminateAndCount(bool currentRunColor, int currentRunLength, Span<int> h)
    {
        if (currentRunColor)
        {
            FinderPenaltyAddHistory(currentRunLength, h);
            currentRunLength = 0;
        }
        currentRunLength += Size; // light border
        FinderPenaltyAddHistory(currentRunLength, h);
        return FinderPenaltyCountPatterns(h);
    }

    private void FinderPenaltyAddHistory(int currentRunLength, Span<int> h)
    {
        if (h[0] == 0) currentRunLength += Size; // light border before the first run
        h[..6].CopyTo(h[1..]);
        h[0] = currentRunLength;
    }

    private static bool GetBit(int x, int i) => ((x >> i) & 1) != 0;

    private sealed class BitBuffer(int capacityBits)
    {
        private readonly List<bool> _bits = new(capacityBits);
        public int Length => _bits.Count;

        public void Append(int value, int length)
        {
            for (var i = length - 1; i >= 0; i--) _bits.Add(((value >> i) & 1) != 0);
        }

        public byte[] ToBytes()
        {
            var result = new byte[_bits.Count / 8];
            for (var i = 0; i < _bits.Count; i++) if (_bits[i]) result[i >> 3] |= (byte)(0x80 >> (i & 7));
            return result;
        }
    }
}
