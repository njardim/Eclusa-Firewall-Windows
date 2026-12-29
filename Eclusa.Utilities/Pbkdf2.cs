using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Eclusa.Utilities
{
    public class Pbkdf2
    {
        private const int ITERATIONS_MIN = 100_000;
        private const int ITERATIONS_MAX = 10_000_000;
        private const int MAX_STORAGE_CHARS = 512;
        private const int MIN_SALT_LENGTH = 8;

        // Tag of the only stored format: PBKDF2 directly over the password.
        private const string FORMAT_TAG = "Rfc2898-TWv370";

        public enum HashFunction
        {
            SHA_256,
            SHA_512
        }

        public readonly HashFunction Algorithm;
        public readonly int Iterations;
        public readonly byte[] Salt;
        public byte[]? Hash;

        public Pbkdf2(HashFunction algorithm, int iterations, byte[] salt, byte[] hash)
        {
            if (salt is null)
                throw new ArgumentNullException(nameof(salt));
            if (salt.Length < MIN_SALT_LENGTH)
                throw new ArgumentException("Salt too short.", nameof(salt));
            if (hash is null)
                throw new ArgumentNullException(nameof(hash));
            if ((iterations < ITERATIONS_MIN) || (iterations > ITERATIONS_MAX))
                throw new ArgumentOutOfRangeException(nameof(iterations));

            Algorithm = algorithm;
            Iterations = iterations;
            Salt = salt;
            Hash = hash;
        }

        public Pbkdf2(HashFunction algorithm, int iterations, byte[] salt, string clearText)
        {
            if (salt is null)
                throw new ArgumentNullException(nameof(salt));
            if (salt.Length < MIN_SALT_LENGTH)
                throw new ArgumentException("Salt too short.", nameof(salt));
            if ((iterations < ITERATIONS_MIN) || (iterations > ITERATIONS_MAX))
                throw new ArgumentOutOfRangeException(nameof(iterations));

            Algorithm = algorithm;
            Iterations = iterations;
            Salt = salt;
            Hash = GetHash(clearText);
        }

        public static string Algo2Str(HashFunction algo)
        {
            return algo switch
            {
                HashFunction.SHA_256 => "SHA-256",
                HashFunction.SHA_512 => "SHA-512",
                _ => throw new ArgumentException("Invalid hash function.", nameof(algo))
            };
        }

        public static HashFunction Str2Algo(string algo)
        {
            return algo switch
            {
                "SHA-256" => HashFunction.SHA_256,
                "SHA-512" => HashFunction.SHA_512,
                _ => throw new ArgumentException("Invalid hash function.", nameof(algo))
            };
        }

        public static int GetExpectedNumHashBytes(HashFunction algo)
        {
            return algo switch
            {
                HashFunction.SHA_256 => 32,
                HashFunction.SHA_512 => 64,
                _ => throw new ArgumentException("Invalid hash function.", nameof(algo))
            };
        }

        /// <summary>Format: Rfc2898-TWv370;algorithm;salt;iterations;hash</summary>
        public static Pbkdf2 Parse(string storedHash)
        {
            try
            {
                // Validate total length
                if (string.IsNullOrEmpty(storedHash) || (storedHash.Length > MAX_STORAGE_CHARS))
                    throw new FormatException();

                // Validate number of fields
                var parts = storedHash.Split(';');
                if (parts.Length != 5)
                    throw new FormatException();

                // Validate format tag
                var format = parts[0];
                if (!string.Equals(format, FORMAT_TAG, StringComparison.Ordinal))
                    throw new FormatException();

                // Validate algorithm
                var algo = Str2Algo(parts[1]);

                // Validate salt
                var salt = Convert.FromBase64String(parts[2]);

                // Validate iterations range
                var iterations = int.Parse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture);

                // Validate hash length matches expected numBytes
                byte[] hashBytes = Convert.FromBase64String(parts[4]);
                if (hashBytes.Length != GetExpectedNumHashBytes(algo))
                    throw new FormatException();

                return new Pbkdf2(algo, iterations, salt, hashBytes);
            }
            catch (Exception inner)
            {
                throw new FormatException("Invalid password hash.", inner);
            }
        }

        public byte[] GetHash(string clearText)
        {
            var algo = Algorithm switch
            {
                HashFunction.SHA_256 => HashAlgorithmName.SHA256,
                HashFunction.SHA_512 => HashAlgorithmName.SHA512,
                _ => throw new InvalidOperationException("Invalid algorithm.")
            };
            using var timer = new HierarchicalStopwatch("Password hash calculation");
            using var hasher = new Rfc2898DeriveBytes(clearText, Salt, Iterations, algo);
            return hasher.GetBytes(GetExpectedNumHashBytes(Algorithm));
        }

        [System.Runtime.CompilerServices.MethodImpl(
            System.Runtime.CompilerServices.MethodImplOptions.NoInlining |
            System.Runtime.CompilerServices.MethodImplOptions.NoOptimization)]
        // Also used for the AutoLearn key. Only the length is compared early: it is not secret (fixed-size hashes, keys).
        internal static bool FixedTimeEquals(byte[] left, byte[] right)
        {
            if (left.Length != right.Length)
                return false;

            int diff = 0;
            for (int i = 0; i < left.Length; ++i)
            {
                diff |= left[i] ^ right[i];
            }
            return diff == 0;
        }

        public bool IsHashOf(string clearText)
        {
            if (Hash is null)
                throw new InvalidOperationException("Hash has not yet been calculated.");

            byte[] expectedHash = GetHash(clearText);
            try
            {
                return FixedTimeEquals(Hash, expectedHash);
            }
            finally
            {
                Array.Clear(expectedHash, 0, expectedHash.Length);
            }
        }

        public string ToStorageString()
        {
            if (Hash is null)
                throw new InvalidOperationException("Hash has not yet been calculated.");

            string stored = string.Format(CultureInfo.InvariantCulture, "{0};{1};{2};{3};{4}",
                FORMAT_TAG,
                Algo2Str(Algorithm),
                Convert.ToBase64String(Salt),
                Iterations,
                Convert.ToBase64String(Hash));

            if (stored.Length > MAX_STORAGE_CHARS)
                throw new ArgumentException("Salt too long.");

            return stored;
        }
    }
}
