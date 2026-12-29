using System;
using System.Drawing;
using System.Net;
using System.Reflection;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Eclusa.Utilities;

namespace Eclusa.Tests
{
    [TestClass]
    public class UtilitiesTests
    {
        [TestMethod]
        public void Images_AreLargeEnoughToBeScaledDownOnEveryScreen()
        {
            const BindingFlags AnyStatic = BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public;
            foreach (PropertyInfo image in typeof(Resources.Icons).GetProperties(AnyStatic))
            {
                if (image.GetValue(null) is Bitmap bitmap)
                    Assert.IsTrue(bitmap.Height >= 48, $"{image.Name} is only {bitmap.Height} pixels high.");
                else if (image.GetValue(null) is Icon icon)
                    foreach (int size in new[] { 16, 20, 24, 32, 48 })
                    {
                        using var exact = new Icon(icon, size, size);
                        Assert.AreEqual(size, exact.Width, image.Name);
                        using Bitmap drawn = exact.ToBitmap();
                        Assert.AreEqual(0, drawn.GetPixel(0, 0).A, $"{image.Name} has no transparent corner at {size} pixels.");
                        Assert.AreEqual(255, drawn.GetPixel(size / 2, size / 4).A, $"{image.Name} is empty at {size} pixels.");
                    }
            }

            using Bitmap wide = Utils.FitImage(Resources.Icons.blue_banner, 54, 54);
            Assert.AreEqual(0, wide.GetPixel(27, 2).A, "The proportions are kept.");
            Assert.AreEqual(255, wide.GetPixel(27, 27).A);
        }

        [TestMethod]
        public void SpanDecimalParsing_ValidBoundariesAndRejectsUnicodeOrInvalidDigits()
        {
            Assert.AreEqual(0, "0".AsSpan().DecimalToInt32());
            Assert.AreEqual(2147483647, " 2147483647 ".AsSpan().DecimalToInt32());
            Assert.AreEqual(-2147483648, "-2147483648".AsSpan().DecimalToInt32());
            Assert.AreEqual(42, "+42".AsSpan().DecimalToInt32());

            Assert.AreEqual((ushort)0, "0".AsSpan().DecimalToUInt16());
            Assert.AreEqual((ushort)65535, "65535".AsSpan().DecimalToUInt16());
            Assert.IsTrue("443".AsSpan().TryDecimalToUInt16(out ushort httpsPort));
            Assert.AreEqual((ushort)443, httpsPort);

            // Overflow and negative checks for UInt16
            Assert.IsFalse("65536".AsSpan().TryDecimalToUInt16(out _));
            Assert.IsFalse("-1".AsSpan().TryDecimalToUInt16(out _));
            Assert.IsFalse("".AsSpan().TryDecimalToUInt16(out _));
            Assert.IsFalse("+".AsSpan().TryDecimalToUInt16(out _));

            // Adversarial check: non-ASCII Unicode decimal characters must be rejected
            Assert.ThrowsExactly<FormatException>(() => "\uFF11\uFF12".AsSpan().DecimalToInt32()); // Fullwidth '１２'
            Assert.ThrowsExactly<FormatException>(() => "\u0661\u0662".AsSpan().DecimalToInt32()); // Arabic-Indic '١٢'
            Assert.ThrowsExactly<OverflowException>(() => "2147483648".AsSpan().DecimalToInt32());
            Assert.ThrowsExactly<OverflowException>(() => "12345678901".AsSpan().DecimalToInt32());
        }

        [TestMethod]
        public void SpanUtils_CombineAndJoinPaths_ProducesExpectedStrings()
        {
            Assert.AreEqual(@"C:\Program Files\Eclusa", SpanUtils.CombinePath(@"C:\Program Files".AsSpan(), "Eclusa".AsSpan()));
            Assert.AreEqual(@"C:\Program Files\Eclusa", SpanUtils.CombinePath(@"C:\Program Files\".AsSpan(), "Eclusa".AsSpan()));
            Assert.AreEqual("Eclusa", SpanUtils.CombinePath(ReadOnlySpan<char>.Empty, "Eclusa".AsSpan()));
            Assert.AreEqual(@"C:\Eclusa", SpanUtils.CombinePath(@"C:\Eclusa".AsSpan(), ReadOnlySpan<char>.Empty));
            Assert.AreEqual("a:b", SpanUtils.Join("a".AsSpan(), "b".AsSpan(), ':'));
        }

        [TestMethod]
        public void IpAddrMask_CidrBoundsAndSubnetContainment_EnforcesIPv4AndIPv6Limits()
        {
            var v4 = IpAddrMask.Parse("192.168.10.42/24");
            Assert.IsTrue(v4.IsIPv4);
            Assert.AreEqual(24, v4.PrefixLen);
            Assert.AreEqual(IPAddress.Parse("255.255.255.0"), v4.SubnetMask);
            Assert.IsTrue(v4.ContainsHost(IPAddress.Parse("192.168.10.1")));
            Assert.IsTrue(v4.ContainsHost(IPAddress.Parse("192.168.10.255")));
            Assert.IsFalse(v4.ContainsHost(IPAddress.Parse("192.168.11.1")));

            var v4Zero = IpAddrMask.Parse("0.0.0.0/0");
            Assert.AreEqual(IPAddress.Parse("0.0.0.0"), v4Zero.SubnetMask);
            Assert.IsTrue(v4Zero.ContainsHost(IPAddress.Parse("8.8.8.8")));

            var v6 = IpAddrMask.Parse("2001:db8::1/64");
            Assert.IsTrue(v6.IsIPv6);
            Assert.IsTrue(v6.ContainsHost(IPAddress.Parse("2001:db8::ffff")));
            Assert.IsFalse(v6.ContainsHost(IPAddress.Parse("2001:db8:0:1::1")));

            // Adversarial out-of-range CIDR prefix lengths
            Assert.ThrowsExactly<FormatException>(() => IpAddrMask.Parse("10.0.0.1/33"));
            Assert.ThrowsExactly<FormatException>(() => IpAddrMask.Parse("10.0.0.1/-1"));
            Assert.ThrowsExactly<FormatException>(() => IpAddrMask.Parse("2001:db8::/129"));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new IpAddrMask(IPAddress.Loopback, 33));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new IpAddrMask(IPAddress.IPv6Loopback, -1));
        }

        [TestMethod]
        public void CircularBuffer_WraparoundAndNegativeIndexing_MaintainsInvariants()
        {
            var buf = new CircularBuffer<int>(3);
            buf.Enqueue(10);
            buf.Enqueue(20);
            buf.Enqueue(30);
            buf.Enqueue(40); // Overwrites 10

            Assert.AreEqual(3, buf.Count);
            Assert.AreEqual(20, buf.Peek());
            Assert.AreEqual(20, buf[0]);
            Assert.AreEqual(30, buf[1]);
            Assert.AreEqual(40, buf[2]);
            CollectionAssert.AreEqual(new[] { 20, 30, 40 }, buf.ToArray());

            var copyTarget = new int[5];
            buf.CopyTo(copyTarget, 1);
            CollectionAssert.AreEqual(new[] { 0, 20, 30, 40, 0 }, copyTarget);

            // Adversarial bounds check (including negative indices after wraparound)
            Assert.ThrowsExactly<IndexOutOfRangeException>(() => _ = buf[-1]);
            Assert.ThrowsExactly<IndexOutOfRangeException>(() => buf[-1] = 99);
            Assert.ThrowsExactly<IndexOutOfRangeException>(() => _ = buf[3]);
            Assert.ThrowsExactly<IndexOutOfRangeException>(() => buf[3] = 99);

            Assert.AreEqual(20, buf.Dequeue());
            Assert.AreEqual(30, buf.Dequeue());
            Assert.AreEqual(40, buf.Dequeue());
            Assert.AreEqual(0, buf.Count);
            Assert.ThrowsExactly<InvalidOperationException>(() => buf.Dequeue());
        }

        [TestMethod]
        public void Pbkdf2_StoredFormat_ConstantTimeVerificationAndTamperRejection()
        {
            byte[] salt = Encoding.UTF8.GetBytes("0123456789ABCDEF");
            var pbkdf2 = new Pbkdf2(Pbkdf2.HashFunction.SHA_256, 120_000, salt, "CorrectHorseBatteryStaple!");
            string stored = pbkdf2.ToStorageString();

            Assert.IsTrue(stored.StartsWith("Rfc2898-TWv370;SHA-256;", StringComparison.Ordinal));

            var parsed = Pbkdf2.Parse(stored);
            Assert.IsTrue(parsed.IsHashOf("CorrectHorseBatteryStaple!"));
            Assert.IsFalse(parsed.IsHashOf("CorrectHorseBatteryStaple?"));
            Assert.IsFalse(parsed.IsHashOf(string.Empty));

            // Another tag, or an algorithm that is not accepted, must fail
            Assert.ThrowsExactly<FormatException>(() => Pbkdf2.Parse(stored.Replace("TWv370", "TWv352")));
            Assert.ThrowsExactly<FormatException>(() => Pbkdf2.Parse(stored.Replace("SHA-256", "SHA-1")));

            // Below-minimum iterations or truncated hash must fail parsing
            string lowIter = stored.Replace(";120000;", ";1000;");
            Assert.ThrowsExactly<FormatException>(() => Pbkdf2.Parse(lowIter));
        }
    }
}
