namespace GCrypt.Signing
{
	/// <summary>
	/// Defines a digital signature provider for signing and verifying strings and byte arrays.
	/// </summary>
	public interface IGCryptSigner
	{
		/// <summary>Signs the UTF-8 representation of <paramref name="data"/> and returns a Base64-encoded signature.</summary>
		string Sign(string data);

		/// <summary>Signs <paramref name="data"/> and returns the raw signature bytes.</summary>
		byte[] Sign(byte[] data);

		/// <summary>Verifies a Base64-encoded <paramref name="signature"/> against the UTF-8 representation of <paramref name="data"/>.</summary>
		bool Verify(string data, string signature);

		/// <summary>Verifies <paramref name="signature"/> bytes against <paramref name="data"/>.</summary>
		bool Verify(byte[] data, byte[] signature);
	}
}
