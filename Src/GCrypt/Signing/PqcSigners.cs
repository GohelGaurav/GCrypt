#if HAVE_MLKEM
using System;
using System.Security.Cryptography;
using System.Text;
using GCrypt.Helpers;

namespace GCrypt.Signing
{
	/// <summary>
	/// Post-Quantum ML-DSA (NIST FIPS 204) digital signature provider (.NET 10.0+).
	/// </summary>
	public sealed class MlDsaSigner : IGCryptSigner
	{
		private readonly byte[]? _publicKey;
		private readonly byte[]? _privateKey;
		private readonly MLDsaAlgorithm _algorithm;

		/// <summary>Gets whether ML-DSA is supported on the current OS/runtime.</summary>
		public static bool IsSupported => MLDsa.IsSupported;

		/// <summary>Initializes an <see cref="MlDsaSigner"/> with ML-DSA public and/or private keys.</summary>
		public MlDsaSigner(byte[]? publicKey = null, byte[]? privateKey = null, MLDsaAlgorithm? algorithm = null)
		{
			if ((publicKey == null || publicKey.Length == 0) && (privateKey == null || privateKey.Length == 0))
				throw new ArgumentException("At least one ML-DSA public or private key must be provided.");

			_publicKey = publicKey;
			_privateKey = privateKey;
			_algorithm = algorithm ?? MLDsaAlgorithm.MLDsa65;
		}

		/// <summary>Generates a new ML-DSA key pair.</summary>
		public static (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair(MLDsaAlgorithm? algorithm = null)
		{
			using var key = MLDsa.GenerateKey(algorithm ?? MLDsaAlgorithm.MLDsa65);
			return (key.ExportMLDsaPublicKey(), key.ExportMLDsaPrivateKey());
		}

		/// <summary>Creates an <see cref="MlDsaSigner"/> by loading key bytes from file paths.</summary>
		public static MlDsaSigner FromFiles(string? publicKeyFilePath = null, string? privateKeyFilePath = null, MLDsaAlgorithm? algorithm = null)
		{
			if (string.IsNullOrEmpty(publicKeyFilePath) && string.IsNullOrEmpty(privateKeyFilePath))
				throw new ArgumentException("At least one ML-DSA public or private key file path must be provided.");

			var pub = !string.IsNullOrEmpty(publicKeyFilePath) ? CryptoHelpers.ReadKeyBytesFromFile(publicKeyFilePath!) : null;
			var priv = !string.IsNullOrEmpty(privateKeyFilePath) ? CryptoHelpers.ReadKeyBytesFromFile(privateKeyFilePath!) : null;
			return new MlDsaSigner(pub, priv, algorithm);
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
			if (_privateKey == null || _privateKey.Length == 0)
				throw new InvalidOperationException("An ML-DSA private key is required for signing.");

			using var key = MLDsa.ImportMLDsaPrivateKey(_algorithm, _privateKey);
			return key.SignData(data);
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

			if (_publicKey != null && _publicKey.Length > 0)
			{
				using var key = MLDsa.ImportMLDsaPublicKey(_algorithm, _publicKey);
				return key.VerifyData(data, signature);
			}
			if (_privateKey != null && _privateKey.Length > 0)
			{
				using var key = MLDsa.ImportMLDsaPrivateKey(_algorithm, _privateKey);
				return key.VerifyData(data, signature);
			}

			throw new InvalidOperationException("No ML-DSA key available for verification.");
		}
	}

#pragma warning disable SYSLIB5006
	/// <summary>
	/// Post-Quantum SLH-DSA (NIST FIPS 205) stateless hash-based signature provider (.NET 10.0+).
	/// </summary>
	public sealed class SlhDsaSigner : IGCryptSigner
	{
		private readonly byte[]? _publicKey;
		private readonly byte[]? _privateKey;
		private readonly SlhDsaAlgorithm _algorithm;

		/// <summary>Gets whether SLH-DSA is supported on the current OS/runtime.</summary>
		public static bool IsSupported => SlhDsa.IsSupported;

		/// <summary>Initializes an <see cref="SlhDsaSigner"/> with SLH-DSA public and/or private keys.</summary>
		public SlhDsaSigner(byte[]? publicKey = null, byte[]? privateKey = null, SlhDsaAlgorithm? algorithm = null)
		{
			if ((publicKey == null || publicKey.Length == 0) && (privateKey == null || privateKey.Length == 0))
				throw new ArgumentException("At least one SLH-DSA public or private key must be provided.");

			_publicKey = publicKey;
			_privateKey = privateKey;
			_algorithm = algorithm ?? SlhDsaAlgorithm.SlhDsaSha2_128s;
		}

		/// <summary>Generates a new SLH-DSA key pair.</summary>
		public static (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair(SlhDsaAlgorithm? algorithm = null)
		{
			using var key = SlhDsa.GenerateKey(algorithm ?? SlhDsaAlgorithm.SlhDsaSha2_128s);
			return (key.ExportSlhDsaPublicKey(), key.ExportSlhDsaPrivateKey());
		}

		/// <summary>Creates an <see cref="SlhDsaSigner"/> by loading key bytes from file paths.</summary>
		public static SlhDsaSigner FromFiles(string? publicKeyFilePath = null, string? privateKeyFilePath = null, SlhDsaAlgorithm? algorithm = null)
		{
			if (string.IsNullOrEmpty(publicKeyFilePath) && string.IsNullOrEmpty(privateKeyFilePath))
				throw new ArgumentException("At least one SLH-DSA public or private key file path must be provided.");

			var pub = !string.IsNullOrEmpty(publicKeyFilePath) ? CryptoHelpers.ReadKeyBytesFromFile(publicKeyFilePath!) : null;
			var priv = !string.IsNullOrEmpty(privateKeyFilePath) ? CryptoHelpers.ReadKeyBytesFromFile(privateKeyFilePath!) : null;
			return new SlhDsaSigner(pub, priv, algorithm);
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
			if (_privateKey == null || _privateKey.Length == 0)
				throw new InvalidOperationException("An SLH-DSA private key is required for signing.");

			using var key = SlhDsa.ImportSlhDsaPrivateKey(_algorithm, _privateKey);
			return key.SignData(data);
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

			if (_publicKey != null && _publicKey.Length > 0)
			{
				using var key = SlhDsa.ImportSlhDsaPublicKey(_algorithm, _publicKey);
				return key.VerifyData(data, signature);
			}
			if (_privateKey != null && _privateKey.Length > 0)
			{
				using var key = SlhDsa.ImportSlhDsaPrivateKey(_algorithm, _privateKey);
				return key.VerifyData(data, signature);
			}

			throw new InvalidOperationException("No SLH-DSA key available for verification.");
		}
	}
}
#endif
