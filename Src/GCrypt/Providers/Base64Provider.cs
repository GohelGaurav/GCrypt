using System;
using System.Text;

namespace GCrypt.Providers
{
	/// <summary>Configuration parameters for <see cref="Base64Provider"/>.</summary>
	public class Base64ProviderParams
	{
		/// <summary>Gets or sets the text encoding (defaults to UTF-8).</summary>
		public Encoding Encoding { get; set; } = Encoding.UTF8;
		/// <summary>Gets or sets whether URL-safe Base64 characters ('-' and '_') are used.</summary>
		public bool UrlSafe { get; set; }
		/// <summary>Gets or sets whether trailing '=' padding is stripped.</summary>
		public bool StripPadding { get; set; }

		internal void ConfirmValue()
		{
			if (Encoding == null)
				throw new ArgumentNullException(nameof(Encoding));
		}
	}

	/// <summary>
	/// Base64 encoding/decoding provider with UTF-8 default, configurable encoding, and optional URL-safe mode.
	/// </summary>
	public sealed class Base64Provider : Base64ProviderParams, IBinaryGCryptProvider
	{
		/// <inheritdoc />
		public string Encrypt(string originalString)
		{
			if (originalString == null)
				throw new ArgumentNullException(nameof(originalString));
			ConfirmValue();

			var base64 = Convert.ToBase64String(Encoding.GetBytes(originalString));
			if (UrlSafe)
			{
				base64 = base64.Replace('+', '-').Replace('/', '_');
			}
			if (StripPadding || UrlSafe)
			{
				base64 = base64.TrimEnd('=');
			}
			return base64;
		}

		/// <inheritdoc />
		public string Decrypt(string encryptedString)
		{
			if (encryptedString == null)
				throw new ArgumentNullException(nameof(encryptedString));
			ConfirmValue();

			var base64 = encryptedString;
			if (UrlSafe)
			{
				base64 = base64.Replace('-', '+').Replace('_', '/');
			}
			var mod = base64.Length % 4;
			if (mod == 2)
				base64 += "==";
			else if (mod == 3)
				base64 += "=";
			else if (mod == 1)
				throw new FormatException("Invalid Base64 string length.");

			return Encoding.GetString(Convert.FromBase64String(base64));
		}

		/// <inheritdoc />
		public byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			var base64 = Convert.ToBase64String(data);
			if (UrlSafe)
				base64 = base64.Replace('+', '-').Replace('/', '_');
			if (StripPadding || UrlSafe)
				base64 = base64.TrimEnd('=');

			return Encoding.ASCII.GetBytes(base64);
		}

		/// <inheritdoc />
		public byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			var base64 = Encoding.ASCII.GetString(data);
			if (UrlSafe)
				base64 = base64.Replace('-', '+').Replace('_', '/');
			var mod = base64.Length % 4;
			if (mod == 2)
				base64 += "==";
			else if (mod == 3)
				base64 += "=";
			else if (mod == 1)
				throw new FormatException("Invalid Base64 data length.");

			return Convert.FromBase64String(base64);
		}
	}
}
