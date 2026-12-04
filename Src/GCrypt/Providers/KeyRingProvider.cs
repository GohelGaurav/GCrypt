using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace GCrypt.Providers
{
	/// <summary>Configuration parameters for <see cref="KeyRingProvider"/>.</summary>
	public class KeyRingProviderParams
	{
		/// <summary>Gets or sets the key ID used for new encryptions.</summary>
		public string PrimaryKeyId { get; set; } = string.Empty;
		/// <summary>Gets the map of key IDs to providers.</summary>
		public Dictionary<string, IGCryptProvider> Providers { get; } = new Dictionary<string, IGCryptProvider>(StringComparer.Ordinal);

		/// <summary>Registers a provider under the specified <paramref name="keyId"/>.</summary>
		public KeyRingProviderParams AddKey(string keyId, IGCryptProvider provider)
		{
			if (string.IsNullOrEmpty(keyId))
				throw new ArgumentNullException(nameof(keyId));
			if (keyId.IndexOf(":", StringComparison.Ordinal) >= 0)
				throw new ArgumentException("Key ID cannot contain ':'.", nameof(keyId));
			if (provider == null)
				throw new ArgumentNullException(nameof(provider));

			Providers[keyId] = provider;
			if (string.IsNullOrEmpty(PrimaryKeyId))
				PrimaryKeyId = keyId;
			return this;
		}

		internal void ConfirmValue()
		{
			if (string.IsNullOrEmpty(PrimaryKeyId))
				throw new ArgumentNullException(nameof(PrimaryKeyId), "PrimaryKeyId must be specified.");
			if (!Providers.ContainsKey(PrimaryKeyId))
				throw new KeyNotFoundException($"PrimaryKeyId '{PrimaryKeyId}' was not found in Providers.");
		}
	}

	/// <summary>
	/// Key rotation provider that tags ciphertext with a key ID so retired keys can still decrypt historical data.
	/// </summary>
	public sealed class KeyRingProvider : KeyRingProviderParams, IBinaryGCryptProvider
	{
		private const string StringPrefix = "v1:";
		private static readonly byte[] BinaryMagic = { (byte)'G', (byte)'K', (byte)'R', (byte)'1' };

		internal KeyRingProvider()
		{
		}

		/// <summary>Initializes a <see cref="KeyRingProvider"/>.</summary>
		public KeyRingProvider(string primaryKeyId, IDictionary<string, IGCryptProvider> providers)
		{
			if (providers == null)
				throw new ArgumentNullException(nameof(providers));
			foreach (var kvp in providers)
			{
				AddKey(kvp.Key, kvp.Value);
			}
			PrimaryKeyId = primaryKeyId;
			ConfirmValue();
		}

		/// <inheritdoc />
		public string Encrypt(string originalString)
		{
			if (originalString == null)
				throw new ArgumentNullException(nameof(originalString));
			ConfirmValue();

			var provider = Providers[PrimaryKeyId];
			var encrypted = provider.Encrypt(originalString);
			return $"{StringPrefix}{PrimaryKeyId}:{encrypted}";
		}

		/// <inheritdoc />
		public string Decrypt(string encryptedString)
		{
			if (encryptedString == null)
				throw new ArgumentNullException(nameof(encryptedString));
			ConfirmValue();

			if (!encryptedString.StartsWith(StringPrefix, StringComparison.Ordinal))
				throw new CryptographicException("Invalid KeyRing ciphertext format (missing version prefix).");

			var rest = encryptedString.Substring(StringPrefix.Length);
			var sepIndex = rest.IndexOf(":", StringComparison.Ordinal);
			if (sepIndex <= 0)
				throw new CryptographicException("Invalid KeyRing ciphertext format (missing key ID).");

			var keyId = rest.Substring(0, sepIndex);
			var payload = rest.Substring(sepIndex + 1);

			if (!Providers.TryGetValue(keyId, out var provider))
				throw new KeyNotFoundException($"No provider registered in KeyRing for key ID '{keyId}'.");

			return provider.Decrypt(payload);
		}

		/// <inheritdoc />
		public byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			var provider = Providers[PrimaryKeyId];
			byte[] encryptedBytes;
			if (provider is IBinaryGCryptProvider binaryProvider)
			{
				encryptedBytes = binaryProvider.Encrypt(data);
			}
			else
			{
				var encoded = Convert.ToBase64String(data);
				encryptedBytes = Encoding.UTF8.GetBytes(provider.Encrypt(encoded));
			}

			var keyIdBytes = Encoding.UTF8.GetBytes(PrimaryKeyId);
			if (keyIdBytes.Length > ushort.MaxValue)
				throw new ArgumentException("PrimaryKeyId is too long.");

			var result = new byte[BinaryMagic.Length + 2 + keyIdBytes.Length + encryptedBytes.Length];
			var offset = 0;
			Buffer.BlockCopy(BinaryMagic, 0, result, offset, BinaryMagic.Length);
			offset += BinaryMagic.Length;
			result[offset++] = (byte)(keyIdBytes.Length >> 8);
			result[offset++] = (byte)(keyIdBytes.Length & 0xFF);
			Buffer.BlockCopy(keyIdBytes, 0, result, offset, keyIdBytes.Length);
			offset += keyIdBytes.Length;
			Buffer.BlockCopy(encryptedBytes, 0, result, offset, encryptedBytes.Length);
			return result;
		}

		/// <inheritdoc />
		public byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));
			ConfirmValue();

			if (data.Length < BinaryMagic.Length + 2)
				throw new CryptographicException("Invalid KeyRing binary payload.");

			for (var i = 0; i < BinaryMagic.Length; i++)
			{
				if (data[i] != BinaryMagic[i])
					throw new CryptographicException("Invalid KeyRing binary payload header.");
			}

			var offset = BinaryMagic.Length;
			var keyIdLen = (data[offset] << 8) | data[offset + 1];
			offset += 2;

			if (data.Length < offset + keyIdLen)
				throw new CryptographicException("Invalid KeyRing binary payload (truncated key ID).");

			var keyId = Encoding.UTF8.GetString(data, offset, keyIdLen);
			offset += keyIdLen;

			if (!Providers.TryGetValue(keyId, out var provider))
				throw new KeyNotFoundException($"No provider registered in KeyRing for key ID '{keyId}'.");

			var payloadLen = data.Length - offset;
			var payload = new byte[payloadLen];
			Buffer.BlockCopy(data, offset, payload, 0, payloadLen);

			if (provider is IBinaryGCryptProvider binaryProvider)
				return binaryProvider.Decrypt(payload);

			var encoded = Encoding.UTF8.GetString(payload);
			return Convert.FromBase64String(provider.Decrypt(encoded));
		}
	}
}
