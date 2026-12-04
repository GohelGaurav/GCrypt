using System;
using System.Text;

namespace GCrypt.Providers
{
	/// <summary>Configuration parameters for <see cref="Base32Provider"/>.</summary>
	public class Base32ProviderParams
	{
		/// <summary>Gets or sets whether trailing '=' padding is stripped.</summary>
		public bool StripPadding { get; set; }
	}

	/// <summary>
	/// RFC 4648 Base32 encoding/decoding provider.
	/// </summary>
	public sealed class Base32Provider : Base32ProviderParams, IBinaryGCryptProvider
	{
		private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

		/// <inheritdoc />
		public string Encrypt(string originalString)
		{
			if (originalString == null)
				throw new ArgumentNullException(nameof(originalString));

			return Encode(Encoding.UTF8.GetBytes(originalString), StripPadding);
		}

		/// <inheritdoc />
		public string Decrypt(string encryptedString)
		{
			if (encryptedString == null)
				throw new ArgumentNullException(nameof(encryptedString));

			return Encoding.UTF8.GetString(Decode(encryptedString));
		}

		/// <inheritdoc />
		public byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			return Encoding.ASCII.GetBytes(Encode(data, StripPadding));
		}

		/// <inheritdoc />
		public byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			return Decode(Encoding.ASCII.GetString(data));
		}

		private static string Encode(byte[] data, bool stripPadding)
		{
			if (data.Length == 0)
				return string.Empty;

			var outputLength = ((data.Length + 4) / 5) * 8;
			var result = new StringBuilder(outputLength);

			var buffer = 0;
			var bitsLeft = 0;

			for (var i = 0; i < data.Length; i++)
			{
				buffer = (buffer << 8) | data[i];
				bitsLeft += 8;
				while (bitsLeft >= 5)
				{
					var index = (buffer >> (bitsLeft - 5)) & 0x1F;
					bitsLeft -= 5;
					result.Append(Alphabet[index]);
				}
			}

			if (bitsLeft > 0)
			{
				var index = (buffer << (5 - bitsLeft)) & 0x1F;
				result.Append(Alphabet[index]);
			}

			if (!stripPadding)
			{
				while (result.Length % 8 != 0)
					result.Append('=');
			}

			return result.ToString();
		}

		private static byte[] Decode(string input)
		{
			if (input.Length == 0)
				return Array.Empty<byte>();

			var trimmed = input.TrimEnd('=');
			if (trimmed.Length == 0)
				return Array.Empty<byte>();

			var outBytes = new byte[(trimmed.Length * 5) / 8];
			var buffer = 0;
			var bitsLeft = 0;
			var outIndex = 0;

			for (var i = 0; i < trimmed.Length; i++)
			{
				var c = char.ToUpperInvariant(trimmed[i]);
				var val = Alphabet.IndexOf(c.ToString(), StringComparison.Ordinal);
				if (val < 0)
					throw new FormatException($"Invalid Base32 character '{trimmed[i]}'.");

				buffer = (buffer << 5) | val;
				bitsLeft += 5;
				if (bitsLeft >= 8)
				{
					outBytes[outIndex++] = (byte)((buffer >> (bitsLeft - 8)) & 0xFF);
					bitsLeft -= 8;
				}
			}

			return outBytes;
		}
	}
}
