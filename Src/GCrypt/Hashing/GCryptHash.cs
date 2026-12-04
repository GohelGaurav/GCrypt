using GCrypt.Helpers;

namespace GCrypt.Hashing
{
	/// <summary>
	/// Convenience factory for one-way hashing, HMAC, and password hashing.
	/// </summary>
	public static class GCryptHash
	{
		public static IGCryptHasher Sha256 { get; } = new ShaHasher(ShaAlgorithm.Sha256);
		public static IGCryptHasher Sha512 { get; } = new ShaHasher(ShaAlgorithm.Sha512);

		public static IGCryptHasher HmacSha256(string key) => new HmacHasher(key, ShaAlgorithm.Sha256);
		public static IGCryptHasher HmacSha256(byte[] key) => new HmacHasher(key, ShaAlgorithm.Sha256);

		public static IGCryptHasher HmacSha512(string key) => new HmacHasher(key, ShaAlgorithm.Sha512);
		public static IGCryptHasher HmacSha512(byte[] key) => new HmacHasher(key, ShaAlgorithm.Sha512);

		public static IGCryptHasher Password(int iterations = CryptoHelpers.DefaultIterations)
			=> new Pbkdf2PasswordHasher(iterations);
	}
}
