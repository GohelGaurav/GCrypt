using GCrypt.Helpers;

namespace GCrypt.Hashing
{
	/// <summary>
	/// Convenience factory for one-way hashing, HMAC, and password hashing.
	/// </summary>
	public static class GCryptHash
	{
		/// <summary>Gets a SHA-256 hasher.</summary>
		public static IGCryptHasher Sha256 { get; } = new ShaHasher(ShaAlgorithm.Sha256);
		/// <summary>Gets a SHA-512 hasher.</summary>
		public static IGCryptHasher Sha512 { get; } = new ShaHasher(ShaAlgorithm.Sha512);

		/// <summary>Creates an HMAC-SHA256 hasher with the specified key string.</summary>
		public static IGCryptHasher HmacSha256(string key) => new HmacHasher(key, ShaAlgorithm.Sha256);
		/// <summary>Creates an HMAC-SHA256 hasher with the specified key bytes.</summary>
		public static IGCryptHasher HmacSha256(byte[] key) => new HmacHasher(key, ShaAlgorithm.Sha256);

		/// <summary>Creates an HMAC-SHA512 hasher with the specified key string.</summary>
		public static IGCryptHasher HmacSha512(string key) => new HmacHasher(key, ShaAlgorithm.Sha512);
		/// <summary>Creates an HMAC-SHA512 hasher with the specified key bytes.</summary>
		public static IGCryptHasher HmacSha512(byte[] key) => new HmacHasher(key, ShaAlgorithm.Sha512);

		/// <summary>Creates a salted PBKDF2 password hasher.</summary>
		public static IGCryptHasher Password(int iterations = CryptoHelpers.DefaultIterations)
			=> new Pbkdf2PasswordHasher(iterations);
	}
}
