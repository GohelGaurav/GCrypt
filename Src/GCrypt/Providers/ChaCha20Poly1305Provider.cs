#if HAVE_CHACHA20
using System;
using System.Security.Cryptography;
using GCrypt.Helpers;

namespace GCrypt.Providers
{
	public class ChaCha20Poly1305ProviderParams
	{
		public string? Key { get; set; }
		public byte[]? KeyBytes { get; set; }
		public byte[]? AssociatedData { get; set; }
		public int Iterations { get; set; } = CryptoHelpers.DefaultIterations;
	}

	/// <summary>
	/// Authenticated ChaCha20-Poly1305 encryption provider (available on .NET 8.0+).
	/// </summary>
	public sealed class ChaCha20Poly1305Provider : BinaryGCryptProviderBase
	{
		private const int KeySize = 32;
		private const int NonceSize = 12;
		private const int TagSize = 16;
		private const byte FlagHasSalt = 0x01;

		public string? Key { get; set; }
		public byte[]? KeyBytes { get; set; }
		public byte[]? AssociatedData { get; set; }
		public int Iterations { get; set; } = CryptoHelpers.DefaultIterations;

		internal ChaCha20Poly1305Provider()
		{
		}

		public ChaCha20Poly1305Provider(string key, byte[]? associatedData = null)
		{
			Key = key;
			AssociatedData = associatedData;
			ConfirmValue();
		}

		public ChaCha20Poly1305Provider(byte[] keyBytes, byte[]? associatedData = null)
		{
			KeyBytes = keyBytes ?? throw new ArgumentNullException(nameof(keyBytes));
			AssociatedData = associatedData;
			ConfirmValue();
		}

		internal void ConfirmValue()
		{
			if (string.IsNullOrEmpty(Key) && (KeyBytes == null || KeyBytes.Length == 0))
				throw new ArgumentNullException(nameof(Key), $"Either {nameof(Key)} or {nameof(KeyBytes)} must be provided.");
			if (KeyBytes != null && KeyBytes.Length != KeySize)
				throw new ArgumentException($"{nameof(KeyBytes)} must be {KeySize} bytes for ChaCha20-Poly1305.", nameof(KeyBytes));
			if (Iterations <= 0)
				throw new ArgumentOutOfRangeException(nameof(Iterations));
		}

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
				key = CryptoHelpers.DeriveKey(Key!, salt, KeySize, Iterations);
			}
			else
			{
				key = KeyBytes!;
			}

			var nonce = CryptoHelpers.GenerateRandomBytes(NonceSize);
			var tag = new byte[TagSize];
			var ciphertext = new byte[data.Length];

			using (var chacha = new ChaCha20Poly1305(key))
			{
				chacha.Encrypt(nonce, data, ciphertext, tag, AssociatedData);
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

		public override byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			if (data.Length < 1 + NonceSize + TagSize)
				throw new CryptographicException("Invalid ChaCha20-Poly1305 payload.");

			var offset = 0;
			var flags = data[offset++];
			var hasSalt = (flags & FlagHasSalt) != 0;

			byte[] key;
			if (hasSalt)
			{
				if (string.IsNullOrEmpty(Key))
					throw new CryptographicException("Payload requires a passphrase Key.");
				if (data.Length < offset + CryptoHelpers.SaltSize + NonceSize + TagSize)
					throw new CryptographicException("Invalid ChaCha20-Poly1305 payload.");

				var salt = new byte[CryptoHelpers.SaltSize];
				Buffer.BlockCopy(data, offset, salt, 0, CryptoHelpers.SaltSize);
				offset += CryptoHelpers.SaltSize;
				key = CryptoHelpers.DeriveKey(Key!, salt, KeySize, Iterations);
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
			using (var chacha = new ChaCha20Poly1305(key))
			{
				chacha.Decrypt(nonce, ciphertext, tag, plaintext, AssociatedData);
			}

			return plaintext;
		}
	}
}
#endif
