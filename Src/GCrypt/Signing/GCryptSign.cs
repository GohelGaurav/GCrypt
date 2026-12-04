using System.Security.Cryptography;

namespace GCrypt.Signing
{
	/// <summary>
	/// Convenience factory for digital signature providers.
	/// </summary>
	public static class GCryptSign
	{
		/// <summary>Creates an RSA signer using XML-formatted keys.</summary>
		public static IGCryptSigner Rsa(
			string? publicKeyXml = null,
			string? privateKeyXml = null,
			HashAlgorithmName? hashAlgorithm = null,
			RSASignaturePadding? padding = null)
			=> new RsaSigner(publicKeyXml, privateKeyXml, hashAlgorithm, padding);

		/// <summary>Creates an RSA signer by loading XML or PEM keys from file paths.</summary>
		public static IGCryptSigner RsaFromFiles(
			string? publicKeyFilePath = null,
			string? privateKeyFilePath = null,
			HashAlgorithmName? hashAlgorithm = null,
			RSASignaturePadding? padding = null)
			=> RsaSigner.FromFiles(publicKeyFilePath, privateKeyFilePath, hashAlgorithm, padding);

#if HAVE_RSA_PEM
		/// <summary>Creates an RSA signer using PEM-encoded keys (.NET 8.0+).</summary>
		public static IGCryptSigner RsaPem(
			string? publicKeyPem = null,
			string? privateKeyPem = null,
			HashAlgorithmName? hashAlgorithm = null,
			RSASignaturePadding? padding = null)
			=> RsaSigner.FromPem(publicKeyPem, privateKeyPem, hashAlgorithm, padding);

		/// <summary>Creates an ECDSA signer using PEM-encoded keys (.NET 8.0+).</summary>
		public static IGCryptSigner EcdsaPem(
			string? publicKeyPem = null,
			string? privateKeyPem = null,
			HashAlgorithmName? hashAlgorithm = null)
			=> EcdsaSigner.FromPem(publicKeyPem, privateKeyPem, hashAlgorithm);

		/// <summary>Creates an ECDSA signer by loading PEM-encoded EC keys from file paths (.NET 8.0+).</summary>
		public static IGCryptSigner EcdsaFromFiles(
			string? publicKeyPemFilePath = null,
			string? privateKeyPemFilePath = null,
			HashAlgorithmName? hashAlgorithm = null)
			=> EcdsaSigner.FromFiles(publicKeyPemFilePath, privateKeyPemFilePath, hashAlgorithm);
#endif

		/// <summary>Creates an ECDSA signer using explicit <see cref="ECParameters"/>.</summary>
		public static IGCryptSigner Ecdsa(ECParameters parameters, HashAlgorithmName? hashAlgorithm = null)
			=> new EcdsaSigner(parameters, hashAlgorithm);

#if HAVE_MLKEM
		/// <summary>Creates an ML-DSA (FIPS 204) post-quantum signer (.NET 10.0+).</summary>
		public static IGCryptSigner MlDsa(byte[]? publicKey = null, byte[]? privateKey = null, MLDsaAlgorithm? algorithm = null)
			=> new MlDsaSigner(publicKey, privateKey, algorithm);

		/// <summary>Creates an ML-DSA signer by loading key bytes from file paths (.NET 10.0+).</summary>
		public static IGCryptSigner MlDsaFromFiles(string? publicKeyFilePath = null, string? privateKeyFilePath = null, MLDsaAlgorithm? algorithm = null)
			=> MlDsaSigner.FromFiles(publicKeyFilePath, privateKeyFilePath, algorithm);

#pragma warning disable SYSLIB5006
		/// <summary>Creates an SLH-DSA (FIPS 205) post-quantum signer (.NET 10.0+).</summary>
		public static IGCryptSigner SlhDsa(byte[]? publicKey = null, byte[]? privateKey = null, SlhDsaAlgorithm? algorithm = null)
			=> new SlhDsaSigner(publicKey, privateKey, algorithm);

		/// <summary>Creates an SLH-DSA signer by loading key bytes from file paths (.NET 10.0+).</summary>
		public static IGCryptSigner SlhDsaFromFiles(string? publicKeyFilePath = null, string? privateKeyFilePath = null, SlhDsaAlgorithm? algorithm = null)
			=> SlhDsaSigner.FromFiles(publicKeyFilePath, privateKeyFilePath, algorithm);
#pragma warning restore SYSLIB5006
#endif
	}
}
