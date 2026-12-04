using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace GCrypt
{
	/// <summary>
	/// Represents a configured GCrypt encryption/decryption pipeline instance.
	/// </summary>
	public interface IGCrypter
	{
		string Encrypt(string originalString);
		string Decrypt(string encryptedString);

		byte[] Encrypt(byte[] data);
		byte[] Decrypt(byte[] data);

		void Encrypt(Stream input, Stream output);
		void Decrypt(Stream input, Stream output);

		Task EncryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default);
		Task DecryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default);

		void EncryptFile(string inputPath, string outputPath);
		void DecryptFile(string inputPath, string outputPath);

		Task EncryptFileAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default);
		Task DecryptFileAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default);
	}
}
