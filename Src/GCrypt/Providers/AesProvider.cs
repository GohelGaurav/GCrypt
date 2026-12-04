using System;
using System.IO;
using System.Security.Cryptography;
using GCrypt.Helpers;

namespace GCrypt.Providers
{
	/// <summary>Configuration parameters for <see cref="AesProvider"/>.</summary>
	public class AesProviderParams
	{
		/// <summary>Gets or sets the passphrase used to derive the AES key via PBKDF2.</summary>
		public string? Key { get; set; }
		/// <summary>Gets or sets the raw AES key bytes (16, 24, or 32 bytes).</summary>
		public byte[]? KeyBytes { get; set; }
		/// <summary>Gets or sets the file path to load the raw AES key bytes from.</summary>
		public string? KeyFilePath { get; set; }
		/// <summary>Gets or sets the cipher mode (defaults to <see cref="CipherMode.CBC"/>).</summary>
		public CipherMode Mode { get; set; } = CipherMode.CBC;
		/// <summary>Gets or sets the padding mode (defaults to <see cref="PaddingMode.PKCS7"/>).</summary>
		public PaddingMode Padding { get; set; } = PaddingMode.PKCS7;
		/// <summary>Gets or sets the AES key size in bits (128, 192, or 256).</summary>
		public int KeySizeBits { get; set; } = 256;
		/// <summary>Gets or sets the PBKDF2 iteration count.</summary>
		public int Iterations { get; set; } = CryptoHelpers.DefaultIterations;
		/// <summary>Gets or sets whether Encrypt-then-MAC (HMAC-SHA256) authentication is enabled.</summary>
		public bool UseAuthentication { get; set; } = true;

		internal void ConfirmValue()
		{
			if ((KeyBytes == null || KeyBytes.Length == 0) && !string.IsNullOrEmpty(KeyFilePath))
				KeyBytes = CryptoHelpers.ReadKeyBytesFromFile(KeyFilePath!);

			if (string.IsNullOrEmpty(Key) && (KeyBytes == null || KeyBytes.Length == 0))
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
	/// AES symmetric encryption provider with PBKDF2 key derivation, random IVs, and optional HMAC-SHA256 authentication.
	/// </summary>
	public sealed class AesProvider : AesProviderParams, IBinaryGCryptProvider, IStreamGCryptProvider
	{
		private const byte FlagHasSalt = 0x01;
		private const byte FlagHasHmac = 0x02;
		private const int HmacSize = 32;

		internal AesProvider()
		{
		}

		/// <summary>Initializes an <see cref="AesProvider"/> using a passphrase.</summary>
		public AesProvider(string key, int keySizeBits = 256, bool useAuthentication = true)
		{
			Key = key;
			KeySizeBits = keySizeBits;
			UseAuthentication = useAuthentication;
			ConfirmValue();
		}

		/// <summary>Initializes an <see cref="AesProvider"/> using raw key bytes.</summary>
		public AesProvider(byte[] keyBytes, bool useAuthentication = true)
		{
			KeyBytes = keyBytes ?? throw new ArgumentNullException(nameof(keyBytes));
			KeySizeBits = keyBytes.Length * 8;
			UseAuthentication = useAuthentication;
			ConfirmValue();
		}

		/// <inheritdoc />
		public string Encrypt(string originalString)
		{
			if (originalString == null)
				throw new ArgumentNullException(nameof(originalString));

			return Convert.ToBase64String(Encrypt(System.Text.Encoding.UTF8.GetBytes(originalString)));
		}

		/// <inheritdoc />
		public string Decrypt(string encryptedString)
		{
			if (encryptedString == null)
				throw new ArgumentNullException(nameof(encryptedString));

			return System.Text.Encoding.UTF8.GetString(Decrypt(Convert.FromBase64String(encryptedString)));
		}

		/// <inheritdoc />
		public byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			var useSalt = KeyBytes == null;
			var keyLength = KeySizeBits / 8;
			var totalDerivedLength = UseAuthentication ? keyLength + HmacSize : keyLength;

			byte[]? salt = null;
			byte[] encKey;
			byte[]? hmacKey = null;

			if (useSalt)
			{
				salt = CryptoHelpers.GenerateRandomBytes(CryptoHelpers.SaltSize);
				var derived = CryptoHelpers.DeriveKey(Key!, salt, totalDerivedLength, Iterations);
				encKey = new byte[keyLength];
				Buffer.BlockCopy(derived, 0, encKey, 0, keyLength);
				if (UseAuthentication)
				{
					hmacKey = new byte[HmacSize];
					Buffer.BlockCopy(derived, keyLength, hmacKey, 0, HmacSize);
				}
			}
			else
			{
				encKey = KeyBytes!;
				if (UseAuthentication)
				{
					using var sha = SHA256.Create();
					hmacKey = sha.ComputeHash(encKey);
				}
			}

			using var aes = Aes.Create();
			aes.KeySize = KeySizeBits;
			aes.Mode = Mode;
			aes.Padding = Padding;
			aes.Key = encKey;
			aes.GenerateIV();
			var iv = aes.IV;

			byte[] cipherBytes;
			using (var ms = new MemoryStream())
			using (var encryptor = aes.CreateEncryptor())
			using (var cs = new CryptoStream(ms, encryptor, CryptoStreamMode.Write))
			{
				cs.Write(data, 0, data.Length);
				cs.FlushFinalBlock();
				cipherBytes = ms.ToArray();
			}

			byte flags = 0;
			if (useSalt) flags |= FlagHasSalt;
			if (UseAuthentication) flags |= FlagHasHmac;

			var payloadLength = 1 + (useSalt ? CryptoHelpers.SaltSize : 0) + iv.Length + cipherBytes.Length;
			var result = new byte[payloadLength + (UseAuthentication ? HmacSize : 0)];
			var offset = 0;

			result[offset++] = flags;
			if (useSalt)
			{
				Buffer.BlockCopy(salt!, 0, result, offset, CryptoHelpers.SaltSize);
				offset += CryptoHelpers.SaltSize;
			}
			Buffer.BlockCopy(iv, 0, result, offset, iv.Length);
			offset += iv.Length;
			Buffer.BlockCopy(cipherBytes, 0, result, offset, cipherBytes.Length);
			offset += cipherBytes.Length;

			if (UseAuthentication)
			{
				using var hmac = new HMACSHA256(hmacKey!);
				var tag = hmac.ComputeHash(result, 0, payloadLength);
				Buffer.BlockCopy(tag, 0, result, offset, HmacSize);
			}

			return result;
		}

		/// <inheritdoc />
		public byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			if (data.Length < 17)
				throw new CryptographicException("Invalid AES ciphertext payload.");

			var offset = 0;
			var flags = data[offset++];
			var hasSalt = (flags & FlagHasSalt) != 0;
			var hasHmac = (flags & FlagHasHmac) != 0;

			var keyLength = KeySizeBits / 8;
			var totalDerivedLength = hasHmac ? keyLength + HmacSize : keyLength;

			byte[] encKey;
			byte[]? hmacKey = null;

			if (hasSalt)
			{
				if (string.IsNullOrEmpty(Key))
					throw new CryptographicException("Ciphertext requires a passphrase Key, but none was configured.");
				if (data.Length < offset + CryptoHelpers.SaltSize)
					throw new CryptographicException("Invalid AES ciphertext payload (missing salt).");

				var salt = new byte[CryptoHelpers.SaltSize];
				Buffer.BlockCopy(data, offset, salt, 0, CryptoHelpers.SaltSize);
				offset += CryptoHelpers.SaltSize;

				var derived = CryptoHelpers.DeriveKey(Key!, salt, totalDerivedLength, Iterations);
				encKey = new byte[keyLength];
				Buffer.BlockCopy(derived, 0, encKey, 0, keyLength);
				if (hasHmac)
				{
					hmacKey = new byte[HmacSize];
					Buffer.BlockCopy(derived, keyLength, hmacKey, 0, HmacSize);
				}
			}
			else
			{
				if (KeyBytes == null)
					throw new CryptographicException("Ciphertext requires KeyBytes, but none were configured.");
				encKey = KeyBytes;
				if (hasHmac)
				{
					using var sha = SHA256.Create();
					hmacKey = sha.ComputeHash(encKey);
				}
			}

			var payloadEnd = hasHmac ? data.Length - HmacSize : data.Length;
			if (hasHmac)
			{
				if (payloadEnd <= offset)
					throw new CryptographicException("Invalid AES ciphertext payload (missing MAC).");

				var expectedTag = new byte[HmacSize];
				Buffer.BlockCopy(data, payloadEnd, expectedTag, 0, HmacSize);

				using var hmac = new HMACSHA256(hmacKey!);
				var actualTag = hmac.ComputeHash(data, 0, payloadEnd);
				if (!CryptoHelpers.ConstantTimeEquals(expectedTag, actualTag))
					throw new CryptographicException("AES authentication tag verification failed. Data may be tampered or key is incorrect.");
			}

			using var aes = Aes.Create();
			aes.KeySize = KeySizeBits;
			aes.Mode = Mode;
			aes.Padding = Padding;
			aes.Key = encKey;

			var ivSize = aes.BlockSize / 8;
			if (payloadEnd - offset < ivSize)
				throw new CryptographicException("Invalid AES ciphertext payload (missing IV).");

			var iv = new byte[ivSize];
			Buffer.BlockCopy(data, offset, iv, 0, ivSize);
			offset += ivSize;
			aes.IV = iv;

			var cipherLen = payloadEnd - offset;
			using var ms = new MemoryStream();
			using (var decryptor = aes.CreateDecryptor())
			using (var cs = new CryptoStream(ms, decryptor, CryptoStreamMode.Write))
			{
				cs.Write(data, offset, cipherLen);
				cs.FlushFinalBlock();
			}
			return ms.ToArray();
		}

		/// <inheritdoc />
		public void Encrypt(Stream input, Stream output)
		{
			if (input == null) throw new ArgumentNullException(nameof(input));
			if (output == null) throw new ArgumentNullException(nameof(output));
			var bytes = ReadStream(input);
			var encrypted = Encrypt(bytes);
			output.Write(encrypted, 0, encrypted.Length);
		}

		/// <inheritdoc />
		public void Decrypt(Stream input, Stream output)
		{
			if (input == null) throw new ArgumentNullException(nameof(input));
			if (output == null) throw new ArgumentNullException(nameof(output));
			var bytes = ReadStream(input);
			var decrypted = Decrypt(bytes);
			output.Write(decrypted, 0, decrypted.Length);
		}

		/// <inheritdoc />
		public async System.Threading.Tasks.Task EncryptAsync(Stream input, Stream output, System.Threading.CancellationToken cancellationToken = default)
		{
			if (input == null) throw new ArgumentNullException(nameof(input));
			if (output == null) throw new ArgumentNullException(nameof(output));
			var bytes = await ReadStreamAsync(input, cancellationToken).ConfigureAwait(false);
			var encrypted = Encrypt(bytes);
			await output.WriteAsync(encrypted, 0, encrypted.Length, cancellationToken).ConfigureAwait(false);
		}

		/// <inheritdoc />
		public async System.Threading.Tasks.Task DecryptAsync(Stream input, Stream output, System.Threading.CancellationToken cancellationToken = default)
		{
			if (input == null) throw new ArgumentNullException(nameof(input));
			if (output == null) throw new ArgumentNullException(nameof(output));
			var bytes = await ReadStreamAsync(input, cancellationToken).ConfigureAwait(false);
			var decrypted = Decrypt(bytes);
			await output.WriteAsync(decrypted, 0, decrypted.Length, cancellationToken).ConfigureAwait(false);
		}

		private static byte[] ReadStream(Stream stream)
		{
			using var ms = new MemoryStream();
			stream.CopyTo(ms);
			return ms.ToArray();
		}

		private static async System.Threading.Tasks.Task<byte[]> ReadStreamAsync(Stream stream, System.Threading.CancellationToken cancellationToken)
		{
			using var ms = new MemoryStream();
			await stream.CopyToAsync(ms, 81920, cancellationToken).ConfigureAwait(false);
			return ms.ToArray();
		}
	}
}
