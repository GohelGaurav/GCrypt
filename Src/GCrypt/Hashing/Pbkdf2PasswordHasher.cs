using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using GCrypt.Helpers;

namespace GCrypt.Hashing
{
	/// <summary>
	/// Salted PBKDF2 password hasher with self-contained PHC-style string format and constant-time verification.
	/// </summary>
	public sealed class Pbkdf2PasswordHasher : IGCryptHasher
	{
		private const int SaltSize = 16;
		private const int HashSize = 32;
#if HAVE_PBKDF2_SHA256
		private const string AlgorithmTag = "pbkdf2-sha256";
#else
		private const string AlgorithmTag = "pbkdf2-sha1";
#endif

		/// <summary>Gets the PBKDF2 iteration count.</summary>
		public int Iterations { get; }

		/// <summary>Initializes a <see cref="Pbkdf2PasswordHasher"/>.</summary>
		public Pbkdf2PasswordHasher(int iterations = CryptoHelpers.DefaultIterations)
		{
			if (iterations <= 0)
				throw new ArgumentOutOfRangeException(nameof(iterations));
			Iterations = iterations;
		}

		/// <inheritdoc />
		public string Hash(string input)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));

			var salt = CryptoHelpers.GenerateRandomBytes(SaltSize);
			var hash = Derive(Encoding.UTF8.GetBytes(input), salt, Iterations);
			return $"${AlgorithmTag}${Iterations.ToString(CultureInfo.InvariantCulture)}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
		}

		/// <inheritdoc />
		public byte[] Hash(byte[] input)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));

			return Encoding.UTF8.GetBytes(Hash(Convert.ToBase64String(input)));
		}

		/// <inheritdoc />
		public bool Verify(string input, string expectedHash)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (string.IsNullOrEmpty(expectedHash))
				return false;

			var parts = expectedHash.Split('$');
			if (parts.Length != 5 || !string.IsNullOrEmpty(parts[0]))
				return false;

			var tag = parts[1];
			if (!int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out var iterations) || iterations <= 0)
				return false;

			byte[] salt;
			byte[] expectedBytes;
			try
			{
				salt = Convert.FromBase64String(parts[3]);
				expectedBytes = Convert.FromBase64String(parts[4]);
			}
			catch (FormatException)
			{
				return false;
			}

			byte[] actualBytes;
			var passwordBytes = Encoding.UTF8.GetBytes(input);
			if (string.Equals(tag, "pbkdf2-sha256", StringComparison.Ordinal))
			{
#if HAVE_PBKDF2_SHA256
				using var kdf = new Rfc2898DeriveBytes(passwordBytes, salt, iterations, HashAlgorithmName.SHA256);
				actualBytes = kdf.GetBytes(expectedBytes.Length);
#else
				return false;
#endif
			}
			else if (string.Equals(tag, "pbkdf2-sha1", StringComparison.Ordinal))
			{
				using var kdf = new Rfc2898DeriveBytes(passwordBytes, salt, iterations);
				actualBytes = kdf.GetBytes(expectedBytes.Length);
			}
			else
			{
				return false;
			}

			return CryptoHelpers.ConstantTimeEquals(actualBytes, expectedBytes);
		}

		/// <inheritdoc />
		public bool Verify(byte[] input, byte[] expectedHash)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (expectedHash == null)
				return false;

			return Verify(Convert.ToBase64String(input), Encoding.UTF8.GetString(expectedHash));
		}

		private static byte[] Derive(byte[] passwordBytes, byte[] salt, int iterations)
		{
#if HAVE_PBKDF2_SHA256
			using var kdf = new Rfc2898DeriveBytes(passwordBytes, salt, iterations, HashAlgorithmName.SHA256);
#else
			using var kdf = new Rfc2898DeriveBytes(passwordBytes, salt, iterations);
#endif
			return kdf.GetBytes(HashSize);
		}
	}
}
