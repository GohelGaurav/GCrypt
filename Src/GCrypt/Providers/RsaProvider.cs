using System;
using System.Security.Cryptography;
using GCrypt.Helpers;

namespace GCrypt.Providers
{
	/// <summary>Configuration parameters for <see cref="RsaProvider"/>.</summary>
	public class RsaProviderParams
	{
		/// <summary>Gets or sets the RSA public key in XML format.</summary>
		public string? PublicKeyXml { get; set; }
		/// <summary>Gets or sets the RSA private key in XML format.</summary>
		public string? PrivateKeyXml { get; set; }
#if HAVE_RSA_PEM
		/// <summary>Gets or sets the RSA public key in PEM format (.NET 8.0+).</summary>
		public string? PublicKeyPem { get; set; }
		/// <summary>Gets or sets the RSA private key in PEM format (.NET 8.0+).</summary>
		public string? PrivateKeyPem { get; set; }
#endif
		/// <summary>Gets or sets the file path to load the RSA public key (XML or PEM) from.</summary>
		public string? PublicKeyFilePath { get; set; }
		/// <summary>Gets or sets the file path to load the RSA private key (XML or PEM) from.</summary>
		public string? PrivateKeyFilePath { get; set; }
		/// <summary>Gets or sets the RSA encryption padding (defaults to OAEP-SHA256).</summary>
		public RSAEncryptionPadding Padding { get; set; } = RSAEncryptionPadding.OaepSHA256;

		internal void ConfirmValue()
		{
			var hasXml = !string.IsNullOrEmpty(PublicKeyXml) || !string.IsNullOrEmpty(PrivateKeyXml);
			var hasFile = !string.IsNullOrEmpty(PublicKeyFilePath) || !string.IsNullOrEmpty(PrivateKeyFilePath);
#if HAVE_RSA_PEM
			var hasPem = !string.IsNullOrEmpty(PublicKeyPem) || !string.IsNullOrEmpty(PrivateKeyPem);
			if (!hasXml && !hasPem && !hasFile)
				throw new ArgumentException("At least one RSA public or private key (XML, PEM, or file path) must be provided.");
#else
			if (!hasXml && !hasFile)
				throw new ArgumentException("At least one RSA public or private key (XML or file path) must be provided.");
#endif
		}
	}

	/// <summary>
	/// Asymmetric RSA encryption/decryption provider.
	/// </summary>
	public sealed class RsaProvider : BinaryGCryptProviderBase
	{
		/// <summary>Gets or sets the RSA public key in XML format.</summary>
		public string? PublicKeyXml { get; set; }
		/// <summary>Gets or sets the RSA private key in XML format.</summary>
		public string? PrivateKeyXml { get; set; }
#if HAVE_RSA_PEM
		/// <summary>Gets or sets the RSA public key in PEM format (.NET 8.0+).</summary>
		public string? PublicKeyPem { get; set; }
		/// <summary>Gets or sets the RSA private key in PEM format (.NET 8.0+).</summary>
		public string? PrivateKeyPem { get; set; }
#endif
		/// <summary>Gets or sets the RSA encryption padding (defaults to OAEP-SHA256).</summary>
		public RSAEncryptionPadding Padding { get; set; } = RSAEncryptionPadding.OaepSHA256;
		/// <summary>Gets or sets the file path to load the RSA public key (XML or PEM) from.</summary>
		public string? PublicKeyFilePath { get; set; }
		/// <summary>Gets or sets the file path to load the RSA private key (XML or PEM) from.</summary>
		public string? PrivateKeyFilePath { get; set; }

		internal RsaProvider()
		{
		}

		/// <summary>Initializes an <see cref="RsaProvider"/> using XML keys.</summary>
		public RsaProvider(string? publicKeyXml = null, string? privateKeyXml = null, RSAEncryptionPadding? padding = null)
		{
			PublicKeyXml = publicKeyXml;
			PrivateKeyXml = privateKeyXml;
			if (padding != null)
				Padding = padding;
			ConfirmValue();
		}

		internal void ConfirmValue()
		{
			LoadKeyFromFile(PublicKeyFilePath, isPrivate: false);
			LoadKeyFromFile(PrivateKeyFilePath, isPrivate: true);

			var hasXml = !string.IsNullOrEmpty(PublicKeyXml) || !string.IsNullOrEmpty(PrivateKeyXml);
#if HAVE_RSA_PEM
			var hasPem = !string.IsNullOrEmpty(PublicKeyPem) || !string.IsNullOrEmpty(PrivateKeyPem);
			if (!hasXml && !hasPem)
				throw new ArgumentException("At least one RSA public or private key (XML, PEM, or file path) must be provided.");
#else
			if (!hasXml)
				throw new ArgumentException("At least one RSA public or private key (XML or file path) must be provided.");
#endif
		}

		private void LoadKeyFromFile(string? path, bool isPrivate)
		{
			if (string.IsNullOrEmpty(path))
				return;

			var content = CryptoHelpers.ReadKeyTextFromFile(path!);
#if HAVE_RSA_PEM
			if (content.TrimStart().StartsWith("-----", StringComparison.Ordinal))
			{
				if (isPrivate)
				{
					if (string.IsNullOrEmpty(PrivateKeyPem)) PrivateKeyPem = content;
				}
				else
				{
					if (string.IsNullOrEmpty(PublicKeyPem)) PublicKeyPem = content;
				}
				return;
			}
#endif
			if (isPrivate)
			{
				if (string.IsNullOrEmpty(PrivateKeyXml)) PrivateKeyXml = content;
			}
			else
			{
				if (string.IsNullOrEmpty(PublicKeyXml)) PublicKeyXml = content;
			}
		}

		/// <summary>Generates an RSA key pair in XML format.</summary>
		public static (string PublicKeyXml, string PrivateKeyXml) GenerateKeyPairXml(int keySizeInBits = 2048)
		{
			using var rsa = RSA.Create();
			rsa.KeySize = keySizeInBits;
			return (rsa.ToXmlString(false), rsa.ToXmlString(true));
		}

		/// <inheritdoc />
		public override byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			using var rsa = RSA.Create();
			ImportEncryptionKey(rsa);
			return rsa.Encrypt(data, Padding);
		}

		/// <inheritdoc />
		public override byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			using var rsa = RSA.Create();
			ImportDecryptionKey(rsa);
			return rsa.Decrypt(data, Padding);
		}

		private void ImportEncryptionKey(RSA rsa)
		{
#if HAVE_RSA_PEM
			if (!string.IsNullOrEmpty(PublicKeyPem))
			{
				rsa.ImportFromPem(PublicKeyPem!);
				return;
			}
			if (!string.IsNullOrEmpty(PrivateKeyPem))
			{
				rsa.ImportFromPem(PrivateKeyPem!);
				return;
			}
#endif
			if (!string.IsNullOrEmpty(PublicKeyXml))
			{
				rsa.FromXmlString(PublicKeyXml!);
				return;
			}
			if (!string.IsNullOrEmpty(PrivateKeyXml))
			{
				rsa.FromXmlString(PrivateKeyXml!);
				return;
			}

			throw new InvalidOperationException("No RSA key available for encryption.");
		}

		private void ImportDecryptionKey(RSA rsa)
		{
#if HAVE_RSA_PEM
			if (!string.IsNullOrEmpty(PrivateKeyPem))
			{
				rsa.ImportFromPem(PrivateKeyPem!);
				return;
			}
#endif
			if (!string.IsNullOrEmpty(PrivateKeyXml))
			{
				rsa.FromXmlString(PrivateKeyXml!);
				return;
			}

			throw new InvalidOperationException("An RSA private key is required for decryption.");
		}
	}
}
