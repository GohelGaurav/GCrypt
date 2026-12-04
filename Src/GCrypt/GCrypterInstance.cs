using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using GCrypt.Providers;

namespace GCrypt
{
	/// <summary>
	/// Thread-safe instance implementation of <see cref="IGCrypter"/> executing a configured provider pipeline.
	/// </summary>
	public sealed class GCrypterInstance : IGCrypter
	{
		private readonly IGCryptProvider[] _providers;

		internal GCrypterInstance(IGCryptProvider[] providers)
		{
			_providers = providers != null ? (IGCryptProvider[])providers.Clone() : Array.Empty<IGCryptProvider>();
		}

		internal IGCryptProvider[] Providers => (IGCryptProvider[])_providers.Clone();

		/// <inheritdoc />
		public string Encrypt(string originalString)
		{
			if (originalString == null)
				throw new ArgumentNullException(nameof(originalString));

			var value = originalString;
			for (var i = 0; i < _providers.Length; i++)
			{
				value = _providers[i].Encrypt(value);
			}
			return value;
		}

		/// <inheritdoc />
		public string Decrypt(string encryptedString)
		{
			if (encryptedString == null)
				throw new ArgumentNullException(nameof(encryptedString));

			var value = encryptedString;
			for (var i = _providers.Length - 1; i >= 0; i--)
			{
				value = _providers[i].Decrypt(value);
			}
			return value;
		}

		/// <inheritdoc />
		public byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			var value = data;
			for (var i = 0; i < _providers.Length; i++)
			{
				if (_providers[i] is IBinaryGCryptProvider binaryProvider)
				{
					value = binaryProvider.Encrypt(value);
				}
				else
				{
					var encoded = Convert.ToBase64String(value);
					var encrypted = _providers[i].Encrypt(encoded);
					value = Encoding.UTF8.GetBytes(encrypted);
				}
			}
			return value;
		}

		/// <inheritdoc />
		public byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			var value = data;
			for (var i = _providers.Length - 1; i >= 0; i--)
			{
				if (_providers[i] is IBinaryGCryptProvider binaryProvider)
				{
					value = binaryProvider.Decrypt(value);
				}
				else
				{
					var encoded = Encoding.UTF8.GetString(value);
					var decrypted = _providers[i].Decrypt(encoded);
					value = Convert.FromBase64String(decrypted);
				}
			}
			return value;
		}

		/// <inheritdoc />
		public void Encrypt(Stream input, Stream output)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (output == null)
				throw new ArgumentNullException(nameof(output));

			if (_providers.Length == 1 && _providers[0] is IStreamGCryptProvider streamProvider)
			{
				streamProvider.Encrypt(input, output);
				return;
			}

			var bytes = ReadAllBytes(input);
			var encrypted = Encrypt(bytes);
			output.Write(encrypted, 0, encrypted.Length);
		}

		/// <inheritdoc />
		public void Decrypt(Stream input, Stream output)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (output == null)
				throw new ArgumentNullException(nameof(output));

			if (_providers.Length == 1 && _providers[0] is IStreamGCryptProvider streamProvider)
			{
				streamProvider.Decrypt(input, output);
				return;
			}

			var bytes = ReadAllBytes(input);
			var decrypted = Decrypt(bytes);
			output.Write(decrypted, 0, decrypted.Length);
		}

		/// <inheritdoc />
		public async Task EncryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (output == null)
				throw new ArgumentNullException(nameof(output));

			if (_providers.Length == 1 && _providers[0] is IStreamGCryptProvider streamProvider)
			{
				await streamProvider.EncryptAsync(input, output, cancellationToken).ConfigureAwait(false);
				return;
			}

			var bytes = await ReadAllBytesAsync(input, cancellationToken).ConfigureAwait(false);
			var encrypted = Encrypt(bytes);
			await output.WriteAsync(encrypted, 0, encrypted.Length, cancellationToken).ConfigureAwait(false);
		}

		/// <inheritdoc />
		public async Task DecryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (output == null)
				throw new ArgumentNullException(nameof(output));

			if (_providers.Length == 1 && _providers[0] is IStreamGCryptProvider streamProvider)
			{
				await streamProvider.DecryptAsync(input, output, cancellationToken).ConfigureAwait(false);
				return;
			}

			var bytes = await ReadAllBytesAsync(input, cancellationToken).ConfigureAwait(false);
			var decrypted = Decrypt(bytes);
			await output.WriteAsync(decrypted, 0, decrypted.Length, cancellationToken).ConfigureAwait(false);
		}

		/// <inheritdoc />
		public void EncryptFile(string inputPath, string outputPath)
		{
			if (string.IsNullOrEmpty(inputPath))
				throw new ArgumentNullException(nameof(inputPath));
			if (string.IsNullOrEmpty(outputPath))
				throw new ArgumentNullException(nameof(outputPath));

			using var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read);
			using var output = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None);
			Encrypt(input, output);
		}

		/// <inheritdoc />
		public void DecryptFile(string inputPath, string outputPath)
		{
			if (string.IsNullOrEmpty(inputPath))
				throw new ArgumentNullException(nameof(inputPath));
			if (string.IsNullOrEmpty(outputPath))
				throw new ArgumentNullException(nameof(outputPath));

			using var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read);
			using var output = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None);
			Decrypt(input, output);
		}

		/// <inheritdoc />
		public async Task EncryptFileAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default)
		{
			if (string.IsNullOrEmpty(inputPath))
				throw new ArgumentNullException(nameof(inputPath));
			if (string.IsNullOrEmpty(outputPath))
				throw new ArgumentNullException(nameof(outputPath));

			using var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, true);
			using var output = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true);
			await EncryptAsync(input, output, cancellationToken).ConfigureAwait(false);
		}

		/// <inheritdoc />
		public async Task DecryptFileAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default)
		{
			if (string.IsNullOrEmpty(inputPath))
				throw new ArgumentNullException(nameof(inputPath));
			if (string.IsNullOrEmpty(outputPath))
				throw new ArgumentNullException(nameof(outputPath));

			using var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, true);
			using var output = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true);
			await DecryptAsync(input, output, cancellationToken).ConfigureAwait(false);
		}

		private static byte[] ReadAllBytes(Stream stream)
		{
			if (stream is MemoryStream ms && ms.Position == 0)
				return ms.ToArray();

			using var buffer = new MemoryStream();
			stream.CopyTo(buffer);
			return buffer.ToArray();
		}

		private static async Task<byte[]> ReadAllBytesAsync(Stream stream, CancellationToken cancellationToken)
		{
			if (stream is MemoryStream ms && ms.Position == 0)
				return ms.ToArray();

			using var buffer = new MemoryStream();
			await stream.CopyToAsync(buffer, 81920, cancellationToken).ConfigureAwait(false);
			return buffer.ToArray();
		}
	}
}
