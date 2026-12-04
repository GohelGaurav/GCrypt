namespace GCrypt.Providers
{
	/// <summary>
	/// Defines a string-based encryption and decryption provider.
	/// </summary>
	public interface IGCryptProvider
	{
		/// <summary>Encrypts <paramref name="originalString"/>.</summary>
		string Encrypt(string originalString);

		/// <summary>Decrypts <paramref name="encryptedString"/>.</summary>
		string Decrypt(string encryptedString);
	}
}
