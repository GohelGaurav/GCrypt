using System;
using System.Security.Cryptography;
using System.Text;
using GCrypt.Helpers;

namespace GCrypt.Signing
{
	/// <summary>
	/// RSA digital signature provider supporting XML keys (all TFMs) and PEM keys (.NET 8.0+).
	/// </summary>
	public sealed class RsaSigner : IGCryptSigner
	{
		private readonly string? _publicKeyXml;
		private readonly string? _privateKeyXml;
#if HAVE_RSA_PEM
		private readonly string? _publicKeyPem;
		private readonly string? _privateKeyPem;
#endif
		private readonly HashAlgorithmName _hashAlgorithm;
		private readonly RSASignaturePadding _padding;

		/// <summary>Initializes an <see cref="RsaSigner"/> using XML-formatted RSA keys.</summary>
		public RsaSigner(
			string? publicKeyXml = null,
			string? privateKeyXml = null,
			HashAlgorithmName? hashAlgorithm = null,
			RSASignaturePadding? padding = null)
		{
			if (string.IsNullOrEmpty(publicKeyXml) && string.IsNullOrEmpty(privateKeyXml))
				throw new ArgumentException("At least one RSA public or private XML key must be provided.");

			_publicKeyXml = publicKeyXml;
			_privateKeyXml = privateKeyXml;
			_hashAlgorithm = hashAlgorithm ?? HashAlgorithmName.SHA256;
			_padding = padding ?? RSASignaturePadding.Pss;
		}

#if HAVE_RSA_PEM
		/// <summary>Creates an <see cref="RsaSigner"/> using PEM-encoded RSA keys (.NET 8.0+).</summary>
		public static RsaSigner FromPem(
			string? publicKeyPem = null,
			string? privateKeyPem = null,
			HashAlgorithmName? hashAlgorithm = null,
			RSASignaturePadding? padding = null)
		{
			if (string.IsNullOrEmpty(publicKeyPem) && string.IsNullOrEmpty(privateKeyPem))
				throw new ArgumentException("At least one RSA public or private PEM key must be provided.");

			return new RsaSigner(publicKeyPem, privateKeyPem, hashAlgorithm ?? HashAlgorithmName.SHA256, padding ?? RSASignaturePadding.Pss, isPem: true);
		}

		private RsaSigner(string? publicKeyPem, string? privateKeyPem, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding, bool isPem)
		{
			_ = isPem;
			_publicKeyPem = publicKeyPem;
			_privateKeyPem = privateKeyPem;
			_hashAlgorithm = hashAlgorithm;
			_padding = padding;
		}
#endif

		/// <summary>Creates an <see cref="RsaSigner"/> by loading XML or PEM keys from file paths.</summary>
		public static RsaSigner FromFiles(
			string? publicKeyFilePath = null,
			string? privateKeyFilePath = null,
			HashAlgorithmName? hashAlgorithm = null,
			RSASignaturePadding? padding = null)
		{
			if (string.IsNullOrEmpty(publicKeyFilePath) && string.IsNullOrEmpty(privateKeyFilePath))
				throw new ArgumentException("At least one RSA public or private key file path must be provided.");

			var pub = !string.IsNullOrEmpty(publicKeyFilePath) ? CryptoHelpers.ReadKeyTextFromFile(publicKeyFilePath!) : null;
			var priv = !string.IsNullOrEmpty(privateKeyFilePath) ? CryptoHelpers.ReadKeyTextFromFile(privateKeyFilePath!) : null;
#if HAVE_RSA_PEM
			var isPem = (pub != null && pub.TrimStart().StartsWith("-----", StringComparison.Ordinal))
				|| (priv != null && priv.TrimStart().StartsWith("-----", StringComparison.Ordinal));
			if (isPem)
				return FromPem(pub, priv, hashAlgorithm, padding);
#endif
			return new RsaSigner(pub, priv, hashAlgorithm, padding);
		}

		/// <inheritdoc />
		public string Sign(string data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			return Convert.ToBase64String(Sign(Encoding.UTF8.GetBytes(data)));
		}

		/// <inheritdoc />
		public byte[] Sign(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			using var rsa = RSA.Create();
			ImportPrivateKey(rsa);
			return rsa.SignData(data, _hashAlgorithm, _padding);
		}

		/// <inheritdoc />
		public bool Verify(string data, string signature)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			if (string.IsNullOrEmpty(signature))
				return false;

			try
			{
				return Verify(Encoding.UTF8.GetBytes(data), Convert.FromBase64String(signature));
			}
			catch (FormatException)
			{
				return false;
			}
		}

		/// <inheritdoc />
		public bool Verify(byte[] data, byte[] signature)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			if (signature == null || signature.Length == 0)
				return false;

			using var rsa = RSA.Create();
			ImportPublicKey(rsa);
			return rsa.VerifyData(data, signature, _hashAlgorithm, _padding);
		}

		private void ImportPrivateKey(RSA rsa)
		{
#if HAVE_RSA_PEM
			if (!string.IsNullOrEmpty(_privateKeyPem))
			{
				rsa.ImportFromPem(_privateKeyPem!);
				return;
			}
#endif
			if (!string.IsNullOrEmpty(_privateKeyXml))
			{
				rsa.FromXmlString(_privateKeyXml!);
				return;
			}
			throw new InvalidOperationException("An RSA private key is required for signing.");
		}

		private void ImportPublicKey(RSA rsa)
		{
#if HAVE_RSA_PEM
			if (!string.IsNullOrEmpty(_publicKeyPem))
			{
				rsa.ImportFromPem(_publicKeyPem!);
				return;
			}
			if (!string.IsNullOrEmpty(_privateKeyPem))
			{
				rsa.ImportFromPem(_privateKeyPem!);
				return;
			}
#endif
			if (!string.IsNullOrEmpty(_publicKeyXml))
			{
				rsa.FromXmlString(_publicKeyXml!);
				return;
			}
			if (!string.IsNullOrEmpty(_privateKeyXml))
			{
				rsa.FromXmlString(_privateKeyXml!);
				return;
			}
			throw new InvalidOperationException("No RSA key available for verification.");
		}
	}
}
