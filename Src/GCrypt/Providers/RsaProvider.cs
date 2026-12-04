using System;
using System.Security.Cryptography;

namespace GCrypt.Providers
{
	public class RsaProviderParams
	{
		public string? PublicKeyXml { get; set; }
		public string? PrivateKeyXml { get; set; }
#if HAVE_RSA_PEM
		public string? PublicKeyPem { get; set; }
		public string? PrivateKeyPem { get; set; }
#endif
		public RSAEncryptionPadding Padding { get; set; } = RSAEncryptionPadding.OaepSHA256;

		internal void ConfirmValue()
		{
			var hasXml = !string.IsNullOrEmpty(PublicKeyXml) || !string.IsNullOrEmpty(PrivateKeyXml);
#if HAVE_RSA_PEM
			var hasPem = !string.IsNullOrEmpty(PublicKeyPem) || !string.IsNullOrEmpty(PrivateKeyPem);
			if (!hasXml && !hasPem)
				throw new ArgumentException("At least one RSA public or private key (XML or PEM) must be provided.");
#else
			if (!hasXml)
				throw new ArgumentException("At least one RSA public or private key XML must be provided.");
#endif
		}
	}

	/// <summary>
	/// Asymmetric RSA encryption/decryption provider.
	/// </summary>
	public sealed class RsaProvider : BinaryGCryptProviderBase
	{
		public string? PublicKeyXml { get; set; }
		public string? PrivateKeyXml { get; set; }
#if HAVE_RSA_PEM
		public string? PublicKeyPem { get; set; }
		public string? PrivateKeyPem { get; set; }
#endif
		public RSAEncryptionPadding Padding { get; set; } = RSAEncryptionPadding.OaepSHA256;

		internal RsaProvider()
		{
		}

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
			var hasXml = !string.IsNullOrEmpty(PublicKeyXml) || !string.IsNullOrEmpty(PrivateKeyXml);
#if HAVE_RSA_PEM
			var hasPem = !string.IsNullOrEmpty(PublicKeyPem) || !string.IsNullOrEmpty(PrivateKeyPem);
			if (!hasXml && !hasPem)
				throw new ArgumentException("At least one RSA public or private key (XML or PEM) must be provided.");
#else
			if (!hasXml)
				throw new ArgumentException("At least one RSA public or private key XML must be provided.");
#endif
		}

		public static (string PublicKeyXml, string PrivateKeyXml) GenerateKeyPairXml(int keySizeInBits = 2048)
		{
			using var rsa = RSA.Create();
			rsa.KeySize = keySizeInBits;
			return (rsa.ToXmlString(false), rsa.ToXmlString(true));
		}

		public override byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			using var rsa = RSA.Create();
			ImportEncryptionKey(rsa);
			return rsa.Encrypt(data, Padding);
		}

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
