using System.Diagnostics;
using System.Xml.Linq;
using AbsoluteSinere.Qr;

namespace AbsoluteSinere.Tests.Qr;

[TestClass]
public sealed class QrCodeTests
{
    [TestMethod]
    [DataRow("A")]
    [DataRow("https://localhost/activate?user_code=BCDF-GHJK")]
    [DataRow("https://id.example.com/login/qr/approve?ref=Q2hhbGxlbmdlUmVmZXJlbmNlLTEyMzQ1Njc4OTAxMjM0NTY")]
    [DataRow("Ünïcødé ✓ – 日本語 テキスト")]
    public void RoundTrips_AllMasks(string text)
    {
        for (var mask = 0; mask < 8; mask++)
        {
            var qr = QrCode.Encode(text, QrEcc.Medium, mask);
            var decoded = QrTestDecoder.Decode((x, y) => qr[x, y], qr.Size);
            Assert.AreEqual(text, decoded.Text);
            Assert.AreEqual(mask, decoded.Mask);
            Assert.AreEqual(qr.Version, decoded.Version);
        }
    }

    [TestMethod]
    public void RoundTrips_MultiBlock_And_VersionInfo()
    {
        // Lengths chosen to exercise multi-block interleaving with short+long blocks (v5–v15) and version information (v7+).
        foreach (var len in new[] { 60, 90, 130, 150, 200, 260, 330 })
        {
            var text = "https://id.example.com/x?" + new string('a', len - 25);
            var qr = QrCode.Encode(text);
            var decoded = QrTestDecoder.Decode((x, y) => qr[x, y], qr.Size);
            Assert.AreEqual(text, decoded.Text, $"length {len}, version {qr.Version}");
        }
    }

    [TestMethod]
    public void VersionInformation_MatchesStandardCodeword()
    {
        var qr = QrCode.EncodeAtVersion("v7", 7, QrEcc.Medium);
        // ISO/IEC 18004 Annex D: version 7 information = 000111110010010100.
        var bits = 0;
        for (var i = 0; i < 18; i++) if (qr[qr.Size - 11 + i % 3, i / 3]) bits |= 1 << i;
        Assert.AreEqual(0x07C94, bits);
    }

    [TestMethod]
    [DataRow(QrEcc.Low, 0, 0x77C4)]
    [DataRow(QrEcc.Medium, 0, 0x5412)]
    [DataRow(QrEcc.Quartile, 0, 0x355F)]
    [DataRow(QrEcc.High, 0, 0x1689)]
    [DataRow(QrEcc.Medium, 5, 0x40CE)]
    public void FormatBits_MatchStandardTable(QrEcc ecc, int mask, int expected) =>
        Assert.AreEqual(expected, QrCode.FormatBits(ecc, mask));

    [TestMethod]
    public void ChoosesSmallestVersion_AndRejectsOversizedData()
    {
        Assert.AreEqual(1, QrCode.Encode(new string('x', 14)).Version);   // v1-M byte capacity = 14
        Assert.AreEqual(2, QrCode.Encode(new string('x', 15)).Version);
        Assert.ThrowsExactly<ArgumentException>(() => QrCode.Encode(new string('x', 3000), QrEcc.Medium));
    }

    [TestMethod]
    public void Svg_IsWellFormed_AccessibleAndScriptFree()
    {
        var svg = QrCode.Encode("https://example.com").ToSvg(title: "Scan <me> & go");
        var doc = XDocument.Parse(svg);
        XNamespace ns = "http://www.w3.org/2000/svg";
        Assert.AreEqual(ns + "svg", doc.Root!.Name);
        Assert.AreEqual("img", doc.Root.Attribute("role")?.Value);
        Assert.AreEqual("Scan <me> & go", doc.Root.Element(ns + "title")?.Value);
        Assert.IsFalse(svg.Contains("script", StringComparison.OrdinalIgnoreCase));
    }

    [TestMethod]
    public void Performance_TypicalUrl_IsFast()
    {
        var url = "https://id.example.com/login/qr/approve?ref=" + new string('Z', 43);
        QrCode.Encode(url).ToSvg();
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 100; i++) QrCode.Encode(url).ToSvg();
        sw.Stop();
        Assert.IsLessThan(2000, sw.ElapsedMilliseconds, $"100 encodes took {sw.ElapsedMilliseconds} ms");
    }
}
