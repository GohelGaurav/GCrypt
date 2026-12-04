#if HAVE_MLKEM
using System;
using System.Security.Cryptography;
using GCrypt.Helpers;

namespace GCrypt.Providers
{
	/// <summary>Configuration parameters for <see cref="MlKemProvider"/>.</summary>
	public class MlKemProviderParams
	{
		/// <summary>Gets or sets the ML-KEM public encapsulation key.</summary>
		public byte[]? EncapsulationKey { get; set; }
		/// <summary>Gets or sets the ML-KEM private decapsulation key.</summary>
		public byte[]? DecapsulationKey { get; set; }
		/// <summary>Gets or sets the file path to load the ML-KEM public encapsulation key bytes from.</summary>
		public string? EncapsulationKeyFilePath { get; set; }
		/// <summary>Gets or sets the file path to load the ML-KEM private decapsulation key bytes from.</summary>
		public string? DecapsulationKeyFilePath { get; set; }
		/// <summary>Gets or sets the ML-KEM parameter set (defaults to <see cref="MLKemAlgorithm.MLKem768"/>).</summary>
		public MLKemAlgorithm Algorithm { get; set; } = MLKemAlgorithm.MLKem768;
		/// <summary>Gets or sets optional Additional Authenticated Data (AAD) for AES-GCM.</summary>
		public byte[]? AssociatedData { get; set; }

		internal void ConfirmValue()
		{
			if (Algorithm == null)
				throw new ArgumentNullException(nameof(Algorithm));

			var hasEncap = (EncapsulationKey != null && EncapsulationKey.Length > 0) || !string.IsNullOrEmpty(EncapsulationKeyFilePath);
			var hasDecap = (DecapsulationKey != null && DecapsulationKey.Length > 0) || !string.IsNullOrEmpty(DecapsulationKeyFilePath);
			if (!hasEncap && !hasDecap)
				throw new ArgumentException($"Either {nameof(EncapsulationKey)}/{nameof(EncapsulationKeyFilePath)} or {nameof(DecapsulationKey)}/{nameof(DecapsulationKeyFilePath)} must be provided.");
		}
	}

	/// <summary>
	/// Post-Quantum hybrid encryption provider combining ML-KEM (FIPS 203, default ML-KEM-768) with AES-256-GCM (.NET 10.0+).
	/// </summary>
	public sealed class MlKemProvider : BinaryGCryptProviderBase
	{
		private const int NonceSize = 12;
		private const int TagSize = 16;

		/// <summary>Gets or sets the ML-KEM public encapsulation key.</summary>
		public byte[]? EncapsulationKey { get; set; }
		/// <summary>Gets or sets the ML-KEM private decapsulation key.</summary>
		public byte[]? DecapsulationKey { get; set; }
		/// <summary>Gets or sets the file path to load the ML-KEM public encapsulation key bytes from.</summary>
		public string? EncapsulationKeyFilePath { get; set; }
		/// <summary>Gets or sets the file path to load the ML-KEM private decapsulation key bytes from.</summary>
		public string? DecapsulationKeyFilePath { get; set; }
		/// <summary>Gets or sets the ML-KEM parameter set.</summary>
		public MLKemAlgorithm Algorithm { get; set; } = MLKemAlgorithm.MLKem768;
		/// <summary>Gets or sets optional Additional Authenticated Data (AAD) for AES-GCM.</summary>
		public byte[]? AssociatedData { get; set; }

		/// <summary>Gets whether ML-KEM is supported on the current OS/runtime.</summary>
		public static bool IsSupported => MLKem.IsSupported;

		internal MlKemProvider()
		{
		}

		/// <summary>Initializes an <see cref="MlKemProvider"/>.</summary>
		public MlKemProvider(byte[]? encapsulationKey = null, byte[]? decapsulationKey = null, MLKemAlgorithm? algorithm = null, byte[]? associatedData = null)
		{
			EncapsulationKey = encapsulationKey;
			DecapsulationKey = decapsulationKey;
			if (algorithm != null)
				Algorithm = algorithm;
			AssociatedData = associatedData;
			ConfirmValue();
		}

		internal void ConfirmValue()
		{
			if (Algorithm == null)
				throw new ArgumentNullException(nameof(Algorithm));

			if ((EncapsulationKey == null || EncapsulationKey.Length == 0) && !string.IsNullOrEmpty(EncapsulationKeyFilePath))
				EncapsulationKey = CryptoHelpers.ReadKeyBytesFromFile(EncapsulationKeyFilePath!);
			if ((DecapsulationKey == null || DecapsulationKey.Length == 0) && !string.IsNullOrEmpty(DecapsulationKeyFilePath))
				DecapsulationKey = CryptoHelpers.ReadKeyBytesFromFile(DecapsulationKeyFilePath!);

			var hasEncap = EncapsulationKey != null && EncapsulationKey.Length > 0;
			var hasDecap = DecapsulationKey != null && DecapsulationKey.Length > 0;
			if (!hasEncap && !hasDecap)
				throw new ArgumentException($"Either {nameof(EncapsulationKey)}/{nameof(EncapsulationKeyFilePath)} or {nameof(DecapsulationKey)}/{nameof(DecapsulationKeyFilePath)} must be provided.");
		}

		/// <summary>Generates an ML-KEM key pair.</summary>
		public static (byte[] EncapsulationKey, byte[] DecapsulationKey) GenerateKeyPair(MLKemAlgorithm? algorithm = null)
		{
			using var kem = MLKem.GenerateKey(algorithm ?? MLKemAlgorithm.MLKem768);
			return (kem.ExportEncapsulationKey(), kem.ExportDecapsulationKey());
		}

		/// <inheritdoc />
		public override byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			byte[] kemCiphertext;
			byte[] sharedSecret;

			if (EncapsulationKey != null && EncapsulationKey.Length > 0)
			{
				using var kem = MLKem.ImportEncapsulationKey(Algorithm, EncapsulationKey);
				kem.Encapsulate(out kemCiphertext, out sharedSecret);
			}
			else if (DecapsulationKey != null && DecapsulationKey.Length > 0)
			{
				using var kem = MLKem.ImportDecapsulationKey(Algorithm, DecapsulationKey);
				kem.Encapsulate(out kemCiphertext, out sharedSecret);
			}
			else
			{
				throw new InvalidOperationException("No ML-KEM key available for encryption.");
			}

			var nonce = CryptoHelpers.GenerateRandomBytes(NonceSize);
			var tag = new byte[TagSize];
			var aesCiphertext = new byte[data.Length];

			using (var gcm = new AesGcm(sharedSecret, TagSize))
			{
				gcm.Encrypt(nonce, data, aesCiphertext, tag, AssociatedData);
			}

			var result = new byte[2 + kemCiphertext.Length + NonceSize + TagSize + aesCiphertext.Length];
			var offset = 0;
			result[offset++] = (byte)(kemCiphertext.Length >> 8);
			result[offset++] = (byte)(kemCiphertext.Length & 0xFF);
			Buffer.BlockCopy(kemCiphertext, 0, result, offset, kemCiphertext.Length);
			offset += kemCiphertext.Length;
			Buffer.BlockCopy(nonce, 0, result, offset, NonceSize);
			offset += NonceSize;
			Buffer.BlockCopy(tag, 0, result, offset, TagSize);
			offset += TagSize;
			Buffer.BlockCopy(aesCiphertext, 0, result, offset, aesCiphertext.Length);

			return result;
		}

		/// <inheritdoc />
		public override byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			if (DecapsulationKey == null || DecapsulationKey.Length == 0)
				throw new InvalidOperationException("An ML-KEM decapsulation key is required for decryption.");

			if (data.Length < 2 + NonceSize + TagSize)
				throw new CryptographicException("Invalid ML-KEM hybrid payload.");

			var offset = 0;
			var kemLen = (data[offset] << 8) | data[offset + 1];
			offset += 2;

			if (data.Length < offset + kemLen + NonceSize + TagSize)
				throw new CryptographicException("Invalid ML-KEM hybrid payload (truncated KEM ciphertext).");

			var kemCiphertext = new byte[kemLen];
			Buffer.BlockCopy(data, offset, kemCiphertext, 0, kemLen);
			offset += kemLen;

			var nonce = new byte[NonceSize];
			Buffer.BlockCopy(data, offset, nonce, 0, NonceSize);
			offset += NonceSize;

			var tag = new byte[TagSize];
			Buffer.BlockCopy(data, offset, tag, 0, TagSize);
			offset += TagSize;

			var cipherLen = data.Length - offset;
			var aesCiphertext = new byte[cipherLen];
			Buffer.BlockCopy(data, offset, aesCiphertext, 0, cipherLen);

			byte[] sharedSecret;
			using (var kem = MLKem.ImportDecapsulationKey(Algorithm, DecapsulationKey))
			{
				sharedSecret = kem.Decapsulate(kemCiphertext);
			}

			var plaintext = new byte[cipherLen];
			using (var gcm = new AesGcm(sharedSecret, TagSize))
			{
				gcm.Decrypt(nonce, aesCiphertext, tag, plaintext, AssociatedData);
			}

			return plaintext;
		}
	}
}
#endif
