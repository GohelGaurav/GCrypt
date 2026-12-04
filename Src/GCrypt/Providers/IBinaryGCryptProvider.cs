namespace GCrypt.Providers
{
	/// <summary>
	/// Defines a provider capable of encrypting and decrypting raw byte arrays in addition to strings.
	/// </summary>
	public interface IBinaryGCryptProvider : IGCryptProvider
	{
		byte[] Encrypt(byte[] data);
		byte[] Decrypt(byte[] data);
	}
}
