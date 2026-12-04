using System.Text;

namespace AbsoluteSinere.Tests.Qr;

/// <summary>
/// Independent, test-only QR decoder (ECC level M, versions 1-15, byte mode) written from ISO/IEC 18004 tables.
/// It shares no code with the production encoder: it re-derives function-pattern areas, unmasks, de-interleaves
/// and verifies every Reed-Solomon block via syndromes before parsing the payload.
/// </summary>
internal static class QrTestDecoder
{
    // ISO/IEC 18004 Table 9 (level M): blocks and ECC codewords per block for versions 1..15.
    private static readonly (int Blocks, int Ecc)[] LevelM =
    [
        default, (1, 10), (1, 16), (1, 26), (2, 18), (2, 24), (4, 16), (4, 18), (4, 22), (5, 22), (5, 26), (5, 30), (8, 22), (9, 22), (9, 24), (10, 24),
    ];

    // ISO/IEC 18004 Annex E: alignment pattern centre coordinates.
    private static readonly int[][] Alignment =
    [
        [], [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50], [6, 30, 54], [6, 32, 58], [6, 34, 62], [6, 26, 46, 66], [6, 26, 48, 70],
    ];

    public sealed record Result(string Text, int Version, int Mask, char EccLevel);

    public static Result Decode(Func<int, int, bool> dark, int size)
    {
        var version = (size - 17) / 4;
        if (version is < 1 or > 15 || size != version * 4 + 17) throw new InvalidDataException("Unsupported size.");

        // Format information (first copy), BCH-decoded by nearest valid codeword.
        var raw = 0;
        int[] fx = [8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0];
        int[] fy = [0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8];
        for (var i = 0; i < 15; i++) if (dark(fx[i], fy[i])) raw |= 1 << i;
        var (eccBits, mask) = DecodeFormat(raw);
        // Second copy must agree.
        var raw2 = 0;
        for (var i = 0; i < 8; i++) if (dark(size - 1 - i, 8)) raw2 |= 1 << i;
        for (var i = 8; i < 15; i++) if (dark(8, size - 15 + i)) raw2 |= 1 << i;
        if (DecodeFormat(raw2) != (eccBits, mask)) throw new InvalidDataException("Format copies disagree.");
        if (!dark(8, size - 8)) throw new InvalidDataException("Dark module missing.");
        if (eccBits != 0) throw new InvalidDataException("Test decoder supports level M only.");

        var reserved = Reserved(version, size);
        var bits = new List<bool>();
        for (var right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6) right = 5;
            for (var vert = 0; vert < size; vert++)
            {
                for (var j = 0; j < 2; j++)
                {
                    var x = right - j;
                    var y = ((right + 1) & 2) == 0 ? size - 1 - vert : vert;
                    if (reserved[y, x]) continue;
                    bits.Add(dark(x, y) ^ MaskBit(mask, x, y));
                }
            }
        }
        var totalCodewords = bits.Count / 8;
        var codewords = new byte[totalCodewords];
        for (var i = 0; i < totalCodewords * 8; i++) if (bits[i]) codewords[i >> 3] |= (byte)(0x80 >> (i & 7));

        var (numBlocks, eccLen) = LevelM[version];
        var longBlocks = totalCodewords % numBlocks;
        var shortLen = totalCodewords / numBlocks;
        var blocks = new List<byte>[numBlocks];
        for (var b = 0; b < numBlocks; b++) blocks[b] = [];
        var k = 0;
        var maxData = shortLen - eccLen + 1;
        for (var i = 0; i < maxData; i++)
            for (var b = 0; b < numBlocks; b++)
                if (i < shortLen - eccLen + (b >= numBlocks - longBlocks ? 1 : 0)) blocks[b].Add(codewords[k++]);
        for (var i = 0; i < eccLen; i++)
            for (var b = 0; b < numBlocks; b++) blocks[b].Add(codewords[k++]);

        var data = new List<byte>();
        foreach (var block in blocks)
        {
            for (var s = 0; s < eccLen; s++)
                if (Syndrome(block, s) != 0) throw new InvalidDataException("Reed-Solomon syndrome check failed.");
            data.AddRange(block.Take(block.Count - eccLen));
        }

        // Byte-mode payload.
        var bitPos = 0;
        int Read(int n) { var v = 0; for (var i = 0; i < n; i++, bitPos++) v = (v << 1) | ((data[bitPos >> 3] >> (7 - (bitPos & 7))) & 1); return v; }
        if (Read(4) != 0b0100) throw new InvalidDataException("Not byte mode.");
        var count = Read(version <= 9 ? 8 : 16);
        var payload = new byte[count];
        for (var i = 0; i < count; i++) payload[i] = (byte)Read(8);
        return new Result(Encoding.UTF8.GetString(payload), version, mask, 'M');
    }

    private static (int Ecc, int Mask) DecodeFormat(int raw)
    {
        var best = (-1, -1);
        var bestDist = int.MaxValue;
        for (var data = 0; data < 32; data++)
        {
            var rem = data;
            for (var i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
            var code = ((data << 10) | rem) ^ 0x5412;
            var dist = int.PopCount(code ^ raw);
            if (dist < bestDist) { bestDist = dist; best = (data >> 3, data & 7); }
        }
        if (bestDist > 3) throw new InvalidDataException("Unreadable format information.");
        return best;
    }

    private static bool MaskBit(int mask, int x, int y) => mask switch
    {
        0 => (y + x) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (y + x) % 3 == 0,
        4 => (y / 2 + x / 3) % 2 == 0,
        5 => (y * x) % 2 + (y * x) % 3 == 0,
        6 => ((y * x) % 2 + (y * x) % 3) % 2 == 0,
        _ => ((y + x) % 2 + (y * x) % 3) % 2 == 0,
    };

    private static bool[,] Reserved(int version, int size)
    {
        var r = new bool[size, size];
        void Rect(int x0, int y0, int w, int h) { for (var y = y0; y < y0 + h; y++) for (var x = x0; x < x0 + w; x++) if (x >= 0 && y >= 0 && x < size && y < size) r[y, x] = true; }
        Rect(0, 0, 9, 9); Rect(size - 8, 0, 8, 9); Rect(0, size - 8, 9, 8); // finders + separators + format
        Rect(6, 0, 1, size); Rect(0, 6, size, 1);                          // timing
        var pos = Alignment[version];
        foreach (var cy in pos)
            foreach (var cx in pos)
            {
                if ((cx == 6 && cy == 6) || (cx == 6 && cy == pos[^1]) || (cx == pos[^1] && cy == 6)) continue;
                Rect(cx - 2, cy - 2, 5, 5);
            }
        if (version >= 7) { Rect(size - 11, 0, 3, 6); Rect(0, size - 11, 6, 3); }
        return r;
    }

    private static int Syndrome(List<byte> block, int power)
    {
        // Evaluate the received polynomial at alpha^power (Horner), GF(256) with 0x11D.
        var x = Pow(2, power);
        var result = 0;
        foreach (var c in block) result = Mul(result, x) ^ c;
        return result;
    }

    private static int Pow(int a, int n) { var r = 1; for (var i = 0; i < n; i++) r = Mul(r, a); return r; }

    private static int Mul(int a, int b)
    {
        var r = 0;
        while (b != 0)
        {
            if ((b & 1) != 0) r ^= a;
            a <<= 1;
            if ((a & 0x100) != 0) a ^= 0x11D;
            b >>= 1;
        }
        return r;
    }
}
