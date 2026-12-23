using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace StrongWall
{
    public static class Hasher
    {
        public static string HashStream(Stream stream)
        {
            using SHA256Cng hasher = new();
            return Utils.HexEncode(hasher.ComputeHash(stream));
        }

        /// <summary>
        /// SHA-256 of a file. By default nobody may have it open for writing, which is right for StrongWall's own files. For
        /// a program of someone else's, see <see cref="HashFileInUse"/>.
        /// </summary>
        public static string HashFile(string filePath) => HashFile(filePath, FileShare.Read);

        /// <summary>
        /// SHA-256 of a file others may have open in any way, such as a running program that is being updated.
        /// </summary>
        public static string HashFileInUse(string filePath) => HashFile(filePath, FileShare.ReadWrite | FileShare.Delete);

        private static string HashFile(string filePath, FileShare share)
        {
            using FileStream fs = new(filePath, FileMode.Open, FileAccess.Read, share);
            return HashStream(fs);
        }

        public static string HashString(string text)
        {
            using SHA256Cng hasher = new();
            return Utils.HexEncode(hasher.ComputeHash(Encoding.UTF8.GetBytes(text)));
        }

        public static string HashFileSha1(string filePath)
        {
            using FileStream fs = new(filePath, FileMode.Open, FileAccess.Read);
            using SHA1Cng hasher = new();
            return Utils.HexEncode(hasher.ComputeHash(fs));
        }
    }
}
