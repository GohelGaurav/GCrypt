#if HAVE_AES_GCM
using System;
using System.Security.Cryptography;
using GCrypt.Helpers;

namespace GCrypt.Providers
{
	/// <summary>Configuration parameters for <see cref="AesGcmProvider"/>.</summary>
	public class AesGcmProviderParams
	{
		/// <summary>Gets or sets the passphrase used to derive the AES-GCM key via PBKDF2.</summary>
		public string? Key { get; set; }
		/// <summary>Gets or sets the raw AES-GCM key bytes (16, 24, or 32 bytes).</summary>
		public byte[]? KeyBytes { get; set; }
		/// <summary>Gets or sets the file path to load the raw AES-GCM key bytes from.</summary>
		public string? KeyFilePath { get; set; }
		/// <summary>Gets or sets optional Additional Authenticated Data (AAD).</summary>
		public byte[]? AssociatedData { get; set; }
		/// <summary>Gets or sets the AES key size in bits (128, 192, or 256).</summary>
		public int KeySizeBits { get; set; } = 256;
		/// <summary>Gets or sets the PBKDF2 iteration count.</summary>
		public int Iterations { get; set; } = CryptoHelpers.DefaultIterations;

		internal void ConfirmValue()
		{
			if (string.IsNullOrEmpty(Key) && (KeyBytes == null || KeyBytes.Length == 0) && string.IsNullOrEmpty(KeyFilePath))
				throw new ArgumentNullException(nameof(Key), $"Either {nameof(Key)}, {nameof(KeyBytes)}, or {nameof(KeyFilePath)} must be provided.");

			if (KeySizeBits != 128 && KeySizeBits != 192 && KeySizeBits != 256)
				throw new ArgumentOutOfRangeException(nameof(KeySizeBits), $"{nameof(KeySizeBits)} must be 128, 192, or 256.");

			if (KeyBytes != null && KeyBytes.Length != KeySizeBits / 8)
				throw new ArgumentException($"{nameof(KeyBytes)} length must match {nameof(KeySizeBits)} ({KeySizeBits / 8} bytes).", nameof(KeyBytes));

			if (Iterations <= 0)
				throw new ArgumentOutOfRangeException(nameof(Iterations), $"{nameof(Iterations)} must be positive.");
		}
	}

	/// <summary>
	/// Authenticated AES-GCM encryption provider (available on .NET Standard 2.1, .NET 8.0, .NET 10.0+).
	/// </summary>
	public sealed class AesGcmProvider : BinaryGCryptProviderBase
	{
		private const int NonceSize = 12;
		private const int TagSize = 16;
		private const byte FlagHasSalt = 0x01;

		/// <summary>Gets or sets the passphrase used to derive the key.</summary>
		public string? Key { get; set; }
		/// <summary>Gets or sets the raw key bytes.</summary>
		public byte[]? KeyBytes { get; set; }
		/// <summary>Gets or sets the file path to load the raw AES-GCM key bytes from.</summary>
		public string? KeyFilePath { get; set; }
		/// <summary>Gets or sets optional Additional Authenticated Data (AAD).</summary>
		public byte[]? AssociatedData { get; set; }
		/// <summary>Gets or sets the AES key size in bits.</summary>
		public int KeySizeBits { get; set; } = 256;
		/// <summary>Gets or sets the PBKDF2 iteration count.</summary>
		public int Iterations { get; set; } = CryptoHelpers.DefaultIterations;

		internal AesGcmProvider()
		{
		}

		/// <summary>Initializes an <see cref="AesGcmProvider"/> using a passphrase.</summary>
		public AesGcmProvider(string key, int keySizeBits = 256, byte[]? associatedData = null)
		{
			Key = key;
			KeySizeBits = keySizeBits;
			AssociatedData = associatedData;
			ConfirmValue();
		}

		/// <summary>Initializes an <see cref="AesGcmProvider"/> using raw key bytes.</summary>
		public AesGcmProvider(byte[] keyBytes, byte[]? associatedData = null)
		{
			KeyBytes = keyBytes ?? throw new ArgumentNullException(nameof(keyBytes));
			KeySizeBits = keyBytes.Length * 8;
			AssociatedData = associatedData;
			ConfirmValue();
		}

		internal void ConfirmValue()
		{
			if ((KeyBytes == null || KeyBytes.Length == 0) && !string.IsNullOrEmpty(KeyFilePath))
				KeyBytes = CryptoHelpers.ReadKeyBytesFromFile(KeyFilePath!);

			if (string.IsNullOrEmpty(Key) && (KeyBytes == null || KeyBytes.Length == 0))
				throw new ArgumentNullException(nameof(Key), $"Either {nameof(Key)}, {nameof(KeyBytes)}, or {nameof(KeyFilePath)} must be provided.");
			if (KeySizeBits != 128 && KeySizeBits != 192 && KeySizeBits != 256)
				throw new ArgumentOutOfRangeException(nameof(KeySizeBits));
			if (KeyBytes != null && KeyBytes.Length != KeySizeBits / 8)
				throw new ArgumentException($"{nameof(KeyBytes)} length must match {nameof(KeySizeBits)}.", nameof(KeyBytes));
			if (Iterations <= 0)
				throw new ArgumentOutOfRangeException(nameof(Iterations));
		}

		/// <inheritdoc />
		public override byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			var useSalt = KeyBytes == null;
			byte[]? salt = null;
			byte[] key;
			if (useSalt)
			{
				salt = CryptoHelpers.GenerateRandomBytes(CryptoHelpers.SaltSize);
				key = CryptoHelpers.DeriveKey(Key!, salt, KeySizeBits / 8, Iterations);
			}
			else
			{
				key = KeyBytes!;
			}

			var nonce = CryptoHelpers.GenerateRandomBytes(NonceSize);
			var tag = new byte[TagSize];
			var ciphertext = new byte[data.Length];

#if NET8_0_OR_GREATER
			using (var gcm = new AesGcm(key, TagSize))
#else
			using (var gcm = new AesGcm(key))
#endif
			{
				gcm.Encrypt(nonce, data, ciphertext, tag, AssociatedData);
			}

			var result = new byte[1 + (useSalt ? CryptoHelpers.SaltSize : 0) + NonceSize + TagSize + ciphertext.Length];
			var offset = 0;
			result[offset++] = useSalt ? FlagHasSalt : (byte)0;
			if (useSalt)
			{
				Buffer.BlockCopy(salt!, 0, result, offset, CryptoHelpers.SaltSize);
				offset += CryptoHelpers.SaltSize;
			}
			Buffer.BlockCopy(nonce, 0, result, offset, NonceSize);
			offset += NonceSize;
			Buffer.BlockCopy(tag, 0, result, offset, TagSize);
			offset += TagSize;
			Buffer.BlockCopy(ciphertext, 0, result, offset, ciphertext.Length);

			return result;
		}

		/// <inheritdoc />
		public override byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			if (data.Length < 1 + NonceSize + TagSize)
				throw new CryptographicException("Invalid AES-GCM payload.");

			var offset = 0;
			var flags = data[offset++];
			var hasSalt = (flags & FlagHasSalt) != 0;

			byte[] key;
			if (hasSalt)
			{
				if (string.IsNullOrEmpty(Key))
					throw new CryptographicException("Payload requires a passphrase Key.");
				if (data.Length < offset + CryptoHelpers.SaltSize + NonceSize + TagSize)
					throw new CryptographicException("Invalid AES-GCM payload.");

				var salt = new byte[CryptoHelpers.SaltSize];
				Buffer.BlockCopy(data, offset, salt, 0, CryptoHelpers.SaltSize);
				offset += CryptoHelpers.SaltSize;
				key = CryptoHelpers.DeriveKey(Key!, salt, KeySizeBits / 8, Iterations);
			}
			else
			{
				if (KeyBytes == null)
					throw new CryptographicException("Payload requires KeyBytes.");
				key = KeyBytes;
			}

			var nonce = new byte[NonceSize];
			Buffer.BlockCopy(data, offset, nonce, 0, NonceSize);
			offset += NonceSize;

			var tag = new byte[TagSize];
			Buffer.BlockCopy(data, offset, tag, 0, TagSize);
			offset += TagSize;

			var cipherLen = data.Length - offset;
			var ciphertext = new byte[cipherLen];
			Buffer.BlockCopy(data, offset, ciphertext, 0, cipherLen);

			var plaintext = new byte[cipherLen];
#if NET8_0_OR_GREATER
			using (var gcm = new AesGcm(key, TagSize))
#else
			using (var gcm = new AesGcm(key))
#endif
			{
				gcm.Decrypt(nonce, ciphertext, tag, plaintext, AssociatedData);
			}

			return plaintext;
		}
	}
}
#endif
