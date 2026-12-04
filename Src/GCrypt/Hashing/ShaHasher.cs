using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using GCrypt.Helpers;

namespace GCrypt.Hashing
{
	public enum ShaAlgorithm
	{
		Sha256,
		Sha512
	}

	/// <summary>
	/// One-way SHA-256 / SHA-512 cryptographic hasher.
	/// </summary>
	public sealed class ShaHasher : IGCryptHasher
	{
		private readonly ShaAlgorithm _algorithm;

		public ShaHasher(ShaAlgorithm algorithm = ShaAlgorithm.Sha256)
		{
			_algorithm = algorithm;
		}

		public string Hash(string input)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));

			var hashBytes = Hash(Encoding.UTF8.GetBytes(input));
			return ToHexLower(hashBytes);
		}

		public byte[] Hash(byte[] input)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));

			using HashAlgorithm alg = _algorithm switch
			{
				ShaAlgorithm.Sha256 => SHA256.Create(),
				ShaAlgorithm.Sha512 => SHA512.Create(),
				_ => throw new ArgumentOutOfRangeException(nameof(_algorithm))
			};
			return alg.ComputeHash(input);
		}

		public bool Verify(string input, string expectedHash)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (string.IsNullOrEmpty(expectedHash))
				return false;

			var actual = Encoding.UTF8.GetBytes(Hash(input));
			var expected = Encoding.UTF8.GetBytes(expectedHash.ToLower(CultureInfo.InvariantCulture));
			return CryptoHelpers.ConstantTimeEquals(actual, expected);
		}

		public bool Verify(byte[] input, byte[] expectedHash)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (expectedHash == null)
				return false;

			return CryptoHelpers.ConstantTimeEquals(Hash(input), expectedHash);
		}

		private static string ToHexLower(byte[] bytes)
		{
			var chars = new char[bytes.Length * 2];
			const string hex = "0123456789abcdef";
			for (var i = 0; i < bytes.Length; i++)
			{
				chars[i * 2] = hex[bytes[i] >> 4];
				chars[i * 2 + 1] = hex[bytes[i] & 0x0F];
			}
			return new string(chars);
		}
	}
}
