using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace GCrypt.Providers
{
	/// <summary>
	/// Base class for binary-first providers that automatically bridges string and stream operations.
	/// </summary>
	public abstract class BinaryGCryptProviderBase : IBinaryGCryptProvider, IStreamGCryptProvider
	{
		public abstract byte[] Encrypt(byte[] data);
		public abstract byte[] Decrypt(byte[] data);

		public virtual string Encrypt(string originalString)
		{
			if (originalString == null)
				throw new ArgumentNullException(nameof(originalString));

			var inputBytes = Encoding.UTF8.GetBytes(originalString);
			var encryptedBytes = Encrypt(inputBytes);
			return Convert.ToBase64String(encryptedBytes);
		}

		public virtual string Decrypt(string encryptedString)
		{
			if (encryptedString == null)
				throw new ArgumentNullException(nameof(encryptedString));

			var encryptedBytes = Convert.FromBase64String(encryptedString);
			var decryptedBytes = Decrypt(encryptedBytes);
			return Encoding.UTF8.GetString(decryptedBytes);
		}

		public virtual void Encrypt(Stream input, Stream output)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (output == null)
				throw new ArgumentNullException(nameof(output));

			var inputBytes = ReadAllBytes(input);
			var encryptedBytes = Encrypt(inputBytes);
			output.Write(encryptedBytes, 0, encryptedBytes.Length);
		}

		public virtual void Decrypt(Stream input, Stream output)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (output == null)
				throw new ArgumentNullException(nameof(output));

			var inputBytes = ReadAllBytes(input);
			var decryptedBytes = Decrypt(inputBytes);
			output.Write(decryptedBytes, 0, decryptedBytes.Length);
		}

		public virtual async Task EncryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (output == null)
				throw new ArgumentNullException(nameof(output));

			var inputBytes = await ReadAllBytesAsync(input, cancellationToken).ConfigureAwait(false);
			var encryptedBytes = Encrypt(inputBytes);
			await output.WriteAsync(encryptedBytes, 0, encryptedBytes.Length, cancellationToken).ConfigureAwait(false);
		}

		public virtual async Task DecryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
		{
			if (input == null)
				throw new ArgumentNullException(nameof(input));
			if (output == null)
				throw new ArgumentNullException(nameof(output));

			var inputBytes = await ReadAllBytesAsync(input, cancellationToken).ConfigureAwait(false);
			var decryptedBytes = Decrypt(inputBytes);
			await output.WriteAsync(decryptedBytes, 0, decryptedBytes.Length, cancellationToken).ConfigureAwait(false);
		}

		protected static byte[] ReadAllBytes(Stream stream)
		{
			if (stream is MemoryStream ms && ms.Position == 0)
				return ms.ToArray();

			using var buffer = new MemoryStream();
			stream.CopyTo(buffer);
			return buffer.ToArray();
		}

		protected static async Task<byte[]> ReadAllBytesAsync(Stream stream, CancellationToken cancellationToken)
		{
			if (stream is MemoryStream ms && ms.Position == 0)
				return ms.ToArray();

			using var buffer = new MemoryStream();
			await stream.CopyToAsync(buffer, 81920, cancellationToken).ConfigureAwait(false);
			return buffer.ToArray();
		}
	}
}
