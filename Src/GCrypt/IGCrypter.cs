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
		/// <summary>Encrypts <paramref name="originalString"/>.</summary>
		string Encrypt(string originalString);
		/// <summary>Decrypts <paramref name="encryptedString"/>.</summary>
		string Decrypt(string encryptedString);

		/// <summary>Encrypts <paramref name="data"/>.</summary>
		byte[] Encrypt(byte[] data);
		/// <summary>Decrypts <paramref name="data"/>.</summary>
		byte[] Decrypt(byte[] data);

		/// <summary>Encrypts data from <paramref name="input"/> and writes to <paramref name="output"/>.</summary>
		void Encrypt(Stream input, Stream output);
		/// <summary>Decrypts data from <paramref name="input"/> and writes to <paramref name="output"/>.</summary>
		void Decrypt(Stream input, Stream output);

		/// <summary>Asynchronously encrypts data from <paramref name="input"/> and writes to <paramref name="output"/>.</summary>
		Task EncryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default);
		/// <summary>Asynchronously decrypts data from <paramref name="input"/> and writes to <paramref name="output"/>.</summary>
		Task DecryptAsync(Stream input, Stream output, CancellationToken cancellationToken = default);

		/// <summary>Encrypts the file at <paramref name="inputPath"/> and writes the result to <paramref name="outputPath"/>.</summary>
		void EncryptFile(string inputPath, string outputPath);
		/// <summary>Decrypts the file at <paramref name="inputPath"/> and writes the result to <paramref name="outputPath"/>.</summary>
		void DecryptFile(string inputPath, string outputPath);

		/// <summary>Asynchronously encrypts the file at <paramref name="inputPath"/> and writes the result to <paramref name="outputPath"/>.</summary>
		Task EncryptFileAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default);
		/// <summary>Asynchronously decrypts the file at <paramref name="inputPath"/> and writes the result to <paramref name="outputPath"/>.</summary>
		Task DecryptFileAsync(string inputPath, string outputPath, CancellationToken cancellationToken = default);
	}
}
