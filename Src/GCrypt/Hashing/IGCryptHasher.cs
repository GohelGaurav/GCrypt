namespace GCrypt.Hashing
{
	/// <summary>
	/// Defines a one-way cryptographic hash or password hash provider with constant-time verification.
	/// </summary>
	public interface IGCryptHasher
	{
		string Hash(string input);
		byte[] Hash(byte[] input);
		bool Verify(string input, string expectedHash);
		bool Verify(byte[] input, byte[] expectedHash);
	}
}
