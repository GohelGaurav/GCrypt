using System;
using System.Text;

namespace GCrypt.Providers
{
	/// <summary>Configuration parameters for <see cref="HexProvider"/>.</summary>
	public class HexProviderParams
	{
		/// <summary>Gets or sets whether uppercase hex characters are used.</summary>
		public bool Uppercase { get; set; }
	}

	/// <summary>
	/// Hexadecimal encoding/decoding provider.
	/// </summary>
	public sealed class HexProvider : HexProviderParams, IBinaryGCryptProvider
	{
		/// <inheritdoc />
		public string Encrypt(string originalString)
		{
			if (originalString == null)
				throw new ArgumentNullException(nameof(originalString));

			return ToHex(Encoding.UTF8.GetBytes(originalString), Uppercase);
		}

		/// <inheritdoc />
		public string Decrypt(string encryptedString)
		{
			if (encryptedString == null)
				throw new ArgumentNullException(nameof(encryptedString));

			return Encoding.UTF8.GetString(FromHex(encryptedString));
		}

		/// <inheritdoc />
		public byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			return Encoding.ASCII.GetBytes(ToHex(data, Uppercase));
		}

		/// <inheritdoc />
		public byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			return FromHex(Encoding.ASCII.GetString(data));
		}

		private static string ToHex(byte[] bytes, bool uppercase)
		{
			var alphabet = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
			var chars = new char[bytes.Length * 2];
			for (var i = 0; i < bytes.Length; i++)
			{
				chars[i * 2] = alphabet[bytes[i] >> 4];
				chars[i * 2 + 1] = alphabet[bytes[i] & 0x0F];
			}
			return new string(chars);
		}

		private static byte[] FromHex(string hex)
		{
			if (hex.Length % 2 != 0)
				throw new FormatException("Hex string must have an even length.");

			var result = new byte[hex.Length / 2];
			for (var i = 0; i < result.Length; i++)
			{
				var hi = ParseNibble(hex[i * 2]);
				var lo = ParseNibble(hex[i * 2 + 1]);
				result[i] = (byte)((hi << 4) | lo);
			}
			return result;
		}

		private static int ParseNibble(char c)
		{
			if (c >= '0' && c <= '9') return c - '0';
			if (c >= 'a' && c <= 'f') return c - 'a' + 10;
			if (c >= 'A' && c <= 'F') return c - 'A' + 10;
			throw new FormatException($"Invalid hex character '{c}'.");
		}
	}
}
