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
		void Encrypt(Stream input, Stream output);
		void Decrypt(Stream input, Stream output);
		Task EncryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default);
		Task DecryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default);
	}
}
