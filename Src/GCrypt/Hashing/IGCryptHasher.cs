namespace GCrypt.Hashing
{
	/// <summary>
	/// Defines a one-way cryptographic hash or password hash provider with constant-time verification.
	/// </summary>
	public interface IGCryptHasher
	{
		/// <summary>Computes the hash of <paramref name="input"/>.</summary>
		string Hash(string input);
		/// <summary>Computes the hash of <paramref name="input"/>.</summary>
		byte[] Hash(byte[] input);
		/// <summary>Verifies <paramref name="input"/> against <paramref name="expectedHash"/> in constant time.</summary>
		bool Verify(string input, string expectedHash);
		/// <summary>Verifies <paramref name="input"/> against <paramref name="expectedHash"/> in constant time.</summary>
		bool Verify(byte[] input, byte[] expectedHash);
	}
}
