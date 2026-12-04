using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using GCrypt.Helpers;

namespace GCrypt.Hashing
{
	/// <summary>
	/// Keyed HMAC-SHA256 / HMAC-SHA512 message authentication hasher.
	/// </summary>
	public sealed class HmacHasher : IGCryptHasher
	{
		private readonly byte[] _key;
		private readonly ShaAlgorithm _algorithm;

		/// <summary>Initializes an <see cref="HmacHasher"/> with a string key.</summary>
		public HmacHasher(string key, ShaAlgorithm algorithm = ShaAlgorithm.Sha256)
		{
			if (string.IsNullOrEmpty(key))
				throw new ArgumentNullException(nameof(key));

			_key = Encoding.UTF8.GetBytes(key);
			_algorithm = algorithm;
		}

		/// <summary>Initializes an <see cref="HmacHasher"/> with raw key bytes.</summary>
		public HmacHasher(byte[] key, ShaAlgorithm algorithm = ShaAlgorithm.Sha256)
		{
			if (key == null || key.Length == 0)
				throw new ArgumentNullException(nameof(key));

			_key = (byte[])key.Clone();
			_algorithm = algorithm;
		}

		/// <inheritdoc />
		public string Hash(string input)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));

			var hashBytes = Hash(Encoding.UTF8.GetBytes(input));
			var chars = new char[hashBytes.Length * 2];
			const string hex = "0123456789abcdef";
			for (var i = 0; i < hashBytes.Length; i++)
			{
				chars[i * 2] = hex[hashBytes[i] >> 4];
				chars[i * 2 + 1] = hex[hashBytes[i] & 0x0F];
			}
			return new string(chars);
		}

		/// <inheritdoc />
		public byte[] Hash(byte[] input)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));

			using KeyedHashAlgorithm alg = _algorithm switch
			{
				ShaAlgorithm.Sha256 => new HMACSHA256(_key),
				ShaAlgorithm.Sha512 => new HMACSHA512(_key),
				_ => throw new ArgumentOutOfRangeException(nameof(_algorithm))
			};
			return alg.ComputeHash(input);
		}

		/// <inheritdoc />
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

		/// <inheritdoc />
		public bool Verify(byte[] input, byte[] expectedHash)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (expectedHash == null)
				return false;

			return CryptoHelpers.ConstantTimeEquals(Hash(input), expectedHash);
		}
	}
}
