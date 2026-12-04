using System;
using GCrypt.Providers;

namespace GCrypt
{
	/// <summary>
	/// Fluent registration interface for building a GCrypt provider pipeline.
	/// </summary>
	public interface IProviderRegistration
	{
		/// <summary>Adds a TripleDES encryption provider.</summary>
		IProviderRegistration AddTripleDES(Action<TripleDESProviderParams> func);
		/// <summary>Adds an AES encryption provider.</summary>
		IProviderRegistration AddAes(Action<AesProviderParams> func);
#if HAVE_AES_GCM
		/// <summary>Adds an authenticated AES-GCM encryption provider.</summary>
		IProviderRegistration AddAesGcm(Action<AesGcmProviderParams> func);
#endif
#if HAVE_CHACHA20
		/// <summary>Adds an authenticated ChaCha20-Poly1305 encryption provider.</summary>
		IProviderRegistration AddChaCha20Poly1305(Action<ChaCha20Poly1305ProviderParams> func);
#endif
#if HAVE_MLKEM
		/// <summary>Adds a Post-Quantum ML-KEM + AES-GCM hybrid encryption provider.</summary>
		IProviderRegistration AddMlKem(Action<MlKemProviderParams> func);
#endif
		/// <summary>Adds an asymmetric RSA encryption provider.</summary>
		IProviderRegistration AddRsa(Action<RsaProviderParams> func);
		/// <summary>Adds a key-rotation ring provider.</summary>
		IProviderRegistration AddKeyRing(Action<KeyRingProviderParams> func);
		/// <summary>Adds a UTF-8 Base64 encoding provider.</summary>
		IProviderRegistration AddBase64();
		/// <summary>Adds a configurable Base64 encoding provider.</summary>
		IProviderRegistration AddBase64(Action<Base64ProviderParams> func);
		/// <summary>Adds a hexadecimal encoding provider.</summary>
		IProviderRegistration AddHex();
		/// <summary>Adds a configurable hexadecimal encoding provider.</summary>
		IProviderRegistration AddHex(Action<HexProviderParams> func);
		/// <summary>Adds a Base32 encoding provider.</summary>
		IProviderRegistration AddBase32();
		/// <summary>Adds a configurable Base32 encoding provider.</summary>
		IProviderRegistration AddBase32(Action<Base32ProviderParams> func);
		/// <summary>Adds a GZip compression provider.</summary>
		IProviderRegistration AddGZip();
#if HAVE_BROTLI
		/// <summary>Adds a Brotli compression provider.</summary>
		IProviderRegistration AddBrotli();
#endif
		/// <summary>Adds a string reversal obfuscation provider.</summary>
		IProviderRegistration AddReverse(Action<ReverseProviderParams> func);
		/// <summary>Adds a custom <see cref="IGCryptProvider"/>.</summary>
		IProviderRegistration Add<T>() where T : IGCryptProvider;
		/// <summary>Adds and configures a custom <see cref="IGCryptProvider"/>.</summary>
		IProviderRegistration Add<T>(Action<T> func) where T : IGCryptProvider;

		/// <summary>Configures the global static <see cref="GCrypter"/> pipeline and runs self-tests.</summary>
		bool BuildStatic();
		/// <summary>Builds and validates an independent <see cref="IGCrypter"/> pipeline instance.</summary>
		IGCrypter Build();
		/// <summary>Builds, validates, and registers a named <see cref="IGCrypter"/> pipeline in <see cref="GCrypter"/>.</summary>
		IGCrypter BuildNamed(string name);
	}
}
