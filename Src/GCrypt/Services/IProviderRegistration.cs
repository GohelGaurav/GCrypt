using System;
using GCrypt.Providers;

namespace GCrypt
{
	public interface IProviderRegistration
	{
		IProviderRegistration AddTripleDES(Action<TripleDESProviderParams> func);
		IProviderRegistration AddAes(Action<AesProviderParams> func);
#if HAVE_AES_GCM
		IProviderRegistration AddAesGcm(Action<AesGcmProviderParams> func);
#endif
#if HAVE_CHACHA20
		IProviderRegistration AddChaCha20Poly1305(Action<ChaCha20Poly1305ProviderParams> func);
#endif
		IProviderRegistration AddRsa(Action<RsaProviderParams> func);
		IProviderRegistration AddKeyRing(Action<KeyRingProviderParams> func);
		IProviderRegistration AddBase64();
		IProviderRegistration AddBase64(Action<Base64ProviderParams> func);
		IProviderRegistration AddHex();
		IProviderRegistration AddHex(Action<HexProviderParams> func);
		IProviderRegistration AddBase32();
		IProviderRegistration AddBase32(Action<Base32ProviderParams> func);
		IProviderRegistration AddGZip();
#if HAVE_BROTLI
		IProviderRegistration AddBrotli();
#endif
		IProviderRegistration AddReverse(Action<ReverseProviderParams> func);
		IProviderRegistration Add<T>() where T : IGCryptProvider;
		IProviderRegistration Add<T>(Action<T> func) where T : IGCryptProvider;

		bool BuildStatic();
		IGCrypter Build();
		IGCrypter BuildNamed(string name);
	}
}
