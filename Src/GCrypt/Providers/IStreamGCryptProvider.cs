using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace GCrypt.Providers
{
	/// <summary>
	/// Defines a provider capable of encrypting and decrypting streams synchronously and asynchronously.
	/// </summary>
	public interface IStreamGCryptProvider
	{
		/// <summary>Encrypts data from <paramref name="input"/> and writes to <paramref name="output"/>.</summary>
		void Encrypt(Stream input, Stream output);

		/// <summary>Decrypts data from <paramref name="input"/> and writes to <paramref name="output"/>.</summary>
		void Decrypt(Stream input, Stream output);

		/// <summary>Asynchronously encrypts data from <paramref name="input"/> and writes to <paramref name="output"/>.</summary>
		Task EncryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default);

		/// <summary>Asynchronously decrypts data from <paramref name="input"/> and writes to <paramref name="output"/>.</summary>
		Task DecryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default);
	}
}
