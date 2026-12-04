using System;
using System.IO;
using System.IO.Compression;

namespace GCrypt.Providers
{
	/// <summary>
	/// GZip compression/decompression provider.
	/// </summary>
	public sealed class GZipProvider : BinaryGCryptProviderBase
	{
		/// <inheritdoc />
		public override byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			using var output = new MemoryStream();
			using (var gzip = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true))
			{
				gzip.Write(data, 0, data.Length);
			}
			return output.ToArray();
		}

		/// <inheritdoc />
		public override byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			using var input = new MemoryStream(data);
			using var gzip = new GZipStream(input, CompressionMode.Decompress);
			using var output = new MemoryStream();
			gzip.CopyTo(output);
			return output.ToArray();
		}
	}

#if HAVE_BROTLI
	/// <summary>
	/// Brotli compression/decompression provider (available on .NET Standard 2.1, .NET 8.0, .NET 10.0+).
	/// </summary>
	public sealed class BrotliProvider : BinaryGCryptProviderBase
	{
		/// <inheritdoc />
		public override byte[] Encrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			using var output = new MemoryStream();
			using (var brotli = new BrotliStream(output, CompressionLevel.Optimal, leaveOpen: true))
			{
				brotli.Write(data, 0, data.Length);
			}
			return output.ToArray();
		}

		/// <inheritdoc />
		public override byte[] Decrypt(byte[] data)
		{
			if (data == null)
				throw new ArgumentNullException(nameof(data));

			using var input = new MemoryStream(data);
			using var brotli = new BrotliStream(input, CompressionMode.Decompress);
			using var output = new MemoryStream();
			brotli.CopyTo(output);
			return output.ToArray();
		}
	}
#endif
}
