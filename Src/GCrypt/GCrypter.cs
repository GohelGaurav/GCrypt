using GCrypt.Providers;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace GCrypt
{
	public static class GCrypter
	{
		private static readonly ConcurrentDictionary<string, IGCrypter> _namedCrypters =
			new ConcurrentDictionary<string, IGCrypter>(StringComparer.Ordinal);

		private static GCrypterInstance _defaultInstance = new GCrypterInstance(Array.Empty<IGCryptProvider>());

		internal static IGCryptProvider[] _cryptProviders
		{
			get => _defaultInstance.Providers;
			set => _defaultInstance = new GCrypterInstance(value ?? Array.Empty<IGCryptProvider>());
		}

		internal static bool TestProviders(params IGCryptProvider[] cryptProviders)
		{
			var failingProviders = string.Empty;
			var testProviders = cryptProviders;
			if (testProviders == null || testProviders.Length == 0)
				testProviders = _cryptProviders;

			// Individual Test
			foreach (var item in testProviders)
			{
				var originalString = Guid.NewGuid().ToString();
				if (!string.Equals(originalString, item.Decrypt(item.Encrypt(originalString)), StringComparison.Ordinal))
				{
					failingProviders += item.GetType().Name + ", ";
				}
			}
			if (!string.IsNullOrEmpty(failingProviders))
			{
				failingProviders = failingProviders.Remove(failingProviders.Length - 2);
				throw new Exception($"Invalid providers, providers {failingProviders} are failing individual tests");
			}

			// Sequential Test
			var instance = new GCrypterInstance(testProviders);
			var originalString2 = Guid.NewGuid().ToString();
			var result = instance.Decrypt(instance.Encrypt(originalString2));

			if (string.Equals(originalString2, result, StringComparison.Ordinal))
			{
				return true;
			}
			else
			{
				throw new Exception("Invalid providers, providers are failing sequential test");
			}
		}

		public static void Register(string name, IGCrypter crypter)
		{
			if (string.IsNullOrEmpty(name))
				throw new ArgumentNullException(nameof(name));
			if (crypter == null)
				throw new ArgumentNullException(nameof(crypter));

			_namedCrypters[name] = crypter;
		}

		public static IGCrypter Get(string name)
		{
			if (string.IsNullOrEmpty(name))
				throw new ArgumentNullException(nameof(name));

			if (_namedCrypters.TryGetValue(name, out var crypter))
				return crypter;

			throw new KeyNotFoundException($"No GCrypter pipeline registered with name '{name}'.");
		}

		public static bool TryGet(string name, out IGCrypter? crypter)
		{
			if (string.IsNullOrEmpty(name))
			{
				crypter = null;
				return false;
			}

			return _namedCrypters.TryGetValue(name, out crypter);
		}

		public static bool Remove(string name)
		{
			if (string.IsNullOrEmpty(name))
				return false;

			return _namedCrypters.TryRemove(name, out _);
		}

		public static string Encrypt(string originalString) => _defaultInstance.Encrypt(originalString);
		public static string Decrypt(string encryptedString) => _defaultInstance.Decrypt(encryptedString);

		public static byte[] Encrypt(byte[] data) => _defaultInstance.Encrypt(data);
		public static byte[] Decrypt(byte[] data) => _defaultInstance.Decrypt(data);

		public static void Encrypt(Stream input, Stream output) => _defaultInstance.Encrypt(input, output);
		public static void Decrypt(Stream input, Stream output) => _defaultInstance.Decrypt(input, output);

		public static Task EncryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
			=> _defaultInstance.EncryptAsync(input, output, cancellationToken);

		public static Task DecryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
			=> _defaultInstance.DecryptAsync(input, output, cancellationToken);

		public static void EncryptFile(string inputPath, string outputPath)
			=> _defaultInstance.EncryptFile(inputPath, outputPath);

		public static void DecryptFile(string inputPath, string outputPath)
			=> _defaultInstance.DecryptFile(inputPath, outputPath);

		public static Task EncryptFileAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default)
			=> _defaultInstance.EncryptFileAsync(inputPath, outputPath, cancellationToken);

		public static Task DecryptFileAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default)
			=> _defaultInstance.DecryptFileAsync(inputPath, outputPath, cancellationToken);
	}
}
