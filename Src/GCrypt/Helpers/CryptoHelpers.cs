using System;
using System.Security.Cryptography;
using System.Text;

namespace GCrypt.Helpers
{
	internal static class CryptoHelpers
	{
		internal const int DefaultIterations = 100_000;
		internal const int SaltSize = 16;

		internal static byte[] GenerateRandomBytes(int length)
		{
			var bytes = new byte[length];
			using var rng = RandomNumberGenerator.Create();
			rng.GetBytes(bytes);
			return bytes;
		}

		internal static byte[] DeriveKey(string password, byte[] salt, int keyLengthBytes, int iterations = DefaultIterations)
		{
			if (string.IsNullOrEmpty(password))
				throw new ArgumentNullException(nameof(password));
			if (salt == null)
				throw new ArgumentNullException(nameof(salt));
			if (iterations <= 0)
				throw new ArgumentOutOfRangeException(nameof(iterations));

#if HAVE_PBKDF2_SHA256
			using var kdf = new Rfc2898DeriveBytes(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256);
#else
			using var kdf = new Rfc2898DeriveBytes(Encoding.UTF8.GetBytes(password), salt, iterations);
#endif
			return kdf.GetBytes(keyLengthBytes);
		}

		internal static bool ConstantTimeEquals(byte[] a, byte[] b)
		{
			if (a == null || b == null || a.Length != b.Length)
				return false;

#if HAVE_SPAN
			return CryptographicOperations.FixedTimeEquals(a, b);
#else
			var diff = 0;
			for (var i = 0; i < a.Length; i++)
			{
				diff |= a[i] ^ b[i];
			}
			return diff == 0;
#endif
		}
	}
}
