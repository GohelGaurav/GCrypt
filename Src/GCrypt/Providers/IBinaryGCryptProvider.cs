namespace GCrypt.Providers
{
	/// <summary>
	/// Defines a provider capable of encrypting and decrypting raw byte arrays in addition to strings.
	/// </summary>
	public interface IBinaryGCryptProvider : IGCryptProvider
	{
		/// <summary>Encrypts <paramref name="data"/>.</summary>
		byte[] Encrypt(byte[] data);

		/// <summary>Decrypts <paramref name="data"/>.</summary>
		byte[] Decrypt(byte[] data);
	}
}
