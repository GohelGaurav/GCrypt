using System;
using System.Security.Cryptography;
using System.Text;
using GCrypt.Helpers;

namespace GCrypt.Signing
{
	/// <summary>
	/// ECDSA digital signature provider supporting <see cref="ECParameters"/> (all TFMs) and PEM keys (.NET 8.0+).
	/// </summary>
	public sealed class EcdsaSigner : IGCryptSigner
	{
		private readonly ECParameters? _parameters;
#if HAVE_RSA_PEM
		private readonly string? _publicKeyPem;
		private readonly string? _privateKeyPem;
#endif
		private readonly HashAlgorithmName _hashAlgorithm;

		/// <summary>Initializes an <see cref="EcdsaSigner"/> from explicit <see cref="ECParameters"/>.</summary>
		public EcdsaSigner(ECParameters parameters, HashAlgorithmName? hashAlgorithm = null)
		{
			parameters.Validate();
			_parameters = parameters;
			_hashAlgorithm = hashAlgorithm ?? HashAlgorithmName.SHA256;
		}

#if HAVE_RSA_PEM
		/// <summary>Creates an <see cref="EcdsaSigner"/> from PEM-encoded EC keys (.NET 8.0+).</summary>
		public static EcdsaSigner FromPem(
			string? publicKeyPem = null,
			string? privateKeyPem = null,
			HashAlgorithmName? hashAlgorithm = null)
		{
			if (string.IsNullOrEmpty(publicKeyPem) && string.IsNullOrEmpty(privateKeyPem))
				throw new ArgumentException("At least one ECDSA public or private PEM key must be provided.");

			return new EcdsaSigner(publicKeyPem, privateKeyPem, hashAlgorithm ?? HashAlgorithmName.SHA256);
		}

		private EcdsaSigner(string? publicKeyPem, string? privateKeyPem, HashAlgorithmName hashAlgorithm)
		{
			_publicKeyPem = publicKeyPem;
			_privateKeyPem = privateKeyPem;
			_hashAlgorithm = hashAlgorithm;
		}

		/// <summary>Generates a new ECDSA key pair in PEM format (.NET 8.0+).</summary>
		public static (string PublicKeyPem, string PrivateKeyPem) GenerateKeyPairPem(ECCurve? curve = null)
		{
			using var ecdsa = ECDsa.Create(curve ?? ECCurve.NamedCurves.nistP256);
			return (ecdsa.ExportSubjectPublicKeyInfoPem(), ecdsa.ExportPkcs8PrivateKeyPem());
		}

		/// <summary>Creates an <see cref="EcdsaSigner"/> by loading PEM-encoded EC keys from file paths (.NET 8.0+).</summary>
		public static EcdsaSigner FromFiles(
			string? publicKeyPemFilePath = null,
			string? privateKeyPemFilePath = null,
			HashAlgorithmName? hashAlgorithm = null)
		{
			if (string.IsNullOrEmpty(publicKeyPemFilePath) && string.IsNullOrEmpty(privateKeyPemFilePath))
				throw new ArgumentException("At least one ECDSA public or private key file path must be provided.");

			var pub = !string.IsNullOrEmpty(publicKeyPemFilePath) ? CryptoHelpers.ReadKeyTextFromFile(publicKeyPemFilePath!) : null;
			var priv = !string.IsNullOrEmpty(privateKeyPemFilePath) ? CryptoHelpers.ReadKeyTextFromFile(privateKeyPemFilePath!) : null;
			return FromPem(pub, priv, hashAlgorithm);
		}
#endif

		/// <summary>Generates a new ECDSA key pair as <see cref="ECParameters"/>.</summary>
		public static (ECParameters PublicParameters, ECParameters PrivateParameters) GenerateKeyPair(ECCurve? curve = null)
		{
			using var ecdsa = ECDsa.Create(curve ?? ECCurve.NamedCurves.nistP256);
			return (ecdsa.ExportParameters(false), ecdsa.ExportParameters(true));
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

			using var ecdsa = CreateForSigning();
			return ecdsa.SignData(data, _hashAlgorithm);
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

			using var ecdsa = CreateForVerification();
			return ecdsa.VerifyData(data, signature, _hashAlgorithm);
		}

		private ECDsa CreateForSigning()
		{
			var ecdsa = ECDsa.Create();
#if HAVE_RSA_PEM
			if (!string.IsNullOrEmpty(_privateKeyPem))
			{
				ecdsa.ImportFromPem(_privateKeyPem!);
				return ecdsa;
			}
#endif
			if (_parameters.HasValue)
			{
				if (_parameters.Value.D == null || _parameters.Value.D.Length == 0)
					throw new InvalidOperationException("An ECDSA private key is required for signing.");
				ecdsa.ImportParameters(_parameters.Value);
				return ecdsa;
			}
			throw new InvalidOperationException("An ECDSA private key is required for signing.");
		}

		private ECDsa CreateForVerification()
		{
			var ecdsa = ECDsa.Create();
#if HAVE_RSA_PEM
			if (!string.IsNullOrEmpty(_publicKeyPem))
			{
				ecdsa.ImportFromPem(_publicKeyPem!);
				return ecdsa;
			}
			if (!string.IsNullOrEmpty(_privateKeyPem))
			{
				ecdsa.ImportFromPem(_privateKeyPem!);
				return ecdsa;
			}
#endif
			if (_parameters.HasValue)
			{
				ecdsa.ImportParameters(_parameters.Value);
				return ecdsa;
			}
			throw new InvalidOperationException("No ECDSA key available for verification.");
		}
	}
}
