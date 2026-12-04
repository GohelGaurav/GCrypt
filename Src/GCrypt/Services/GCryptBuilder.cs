using System;
using System.Collections.Generic;
using GCrypt.Providers;

namespace GCrypt
{
	/// <summary>
	/// Fluent builder for configuring and instantiating GCrypt encryption pipelines.
	/// </summary>
	public sealed class GCryptBuilder : IProviderRegistration
	{
		private readonly List<IGCryptProvider> _cryptProviders;

		private GCryptBuilder()
		{
			_cryptProviders = new List<IGCryptProvider>();
		}

		/// <summary>Creates a new <see cref="GCryptBuilder"/> instance.</summary>
		public static IProviderRegistration Create()
		{
			return new GCryptBuilder();
		}

		/// <inheritdoc />
		public IProviderRegistration Add<T>() where T : IGCryptProvider
		{
			var provider = (T)Activator.CreateInstance(typeof(T))!;
			_cryptProviders.Add(provider);
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration Add<T>(Action<T> func) where T : IGCryptProvider
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var provider = (T)Activator.CreateInstance(typeof(T))!;
			func.Invoke(provider);
			_cryptProviders.Add(provider);
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddBase64()
		{
			_cryptProviders.Add(new Base64Provider());
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddBase64(Action<Base64ProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var provider = new Base64Provider();
			func.Invoke(provider);
			provider.ConfirmValue();
			_cryptProviders.Add(provider);
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddHex()
		{
			_cryptProviders.Add(new HexProvider());
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddHex(Action<HexProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var provider = new HexProvider();
			func.Invoke(provider);
			_cryptProviders.Add(provider);
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddBase32()
		{
			_cryptProviders.Add(new Base32Provider());
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddBase32(Action<Base32ProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var provider = new Base32Provider();
			func.Invoke(provider);
			_cryptProviders.Add(provider);
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddGZip()
		{
			_cryptProviders.Add(new GZipProvider());
			return this;
		}

#if HAVE_BROTLI
		/// <inheritdoc />
		public IProviderRegistration AddBrotli()
		{
			_cryptProviders.Add(new BrotliProvider());
			return this;
		}
#endif

		/// <inheritdoc />
		public IProviderRegistration AddReverse(Action<ReverseProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var reverseProvider = new ReverseProvider();
			func.Invoke(reverseProvider);
			reverseProvider.ConfirmValue();
			_cryptProviders.Add(reverseProvider);
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddTripleDES(Action<TripleDESProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var tripleDESProvider = new TripleDESProvider();
			func.Invoke(tripleDESProvider);
			tripleDESProvider.ConfirmValue();
			_cryptProviders.Add(tripleDESProvider);
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddAes(Action<AesProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var aesProvider = new AesProvider();
			func.Invoke(aesProvider);
			aesProvider.ConfirmValue();
			_cryptProviders.Add(aesProvider);
			return this;
		}

#if HAVE_AES_GCM
		/// <inheritdoc />
		public IProviderRegistration AddAesGcm(Action<AesGcmProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var parameters = new AesGcmProviderParams();
			func.Invoke(parameters);
			parameters.ConfirmValue();

			var provider = new AesGcmProvider
			{
				Key = parameters.Key,
				KeyBytes = parameters.KeyBytes,
				KeyFilePath = parameters.KeyFilePath,
				AssociatedData = parameters.AssociatedData,
				KeySizeBits = parameters.KeySizeBits,
				Iterations = parameters.Iterations
			};
			provider.ConfirmValue();
			_cryptProviders.Add(provider);
			return this;
		}
#endif

#if HAVE_CHACHA20
		/// <inheritdoc />
		public IProviderRegistration AddChaCha20Poly1305(Action<ChaCha20Poly1305ProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var parameters = new ChaCha20Poly1305ProviderParams();
			func.Invoke(parameters);

			var provider = new ChaCha20Poly1305Provider
			{
				Key = parameters.Key,
				KeyBytes = parameters.KeyBytes,
				KeyFilePath = parameters.KeyFilePath,
				AssociatedData = parameters.AssociatedData,
				Iterations = parameters.Iterations
			};
			provider.ConfirmValue();
			_cryptProviders.Add(provider);
			return this;
		}
#endif

#if HAVE_MLKEM
		/// <inheritdoc />
		public IProviderRegistration AddMlKem(Action<MlKemProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var parameters = new MlKemProviderParams();
			func.Invoke(parameters);
			parameters.ConfirmValue();

			var provider = new MlKemProvider
			{
				EncapsulationKey = parameters.EncapsulationKey,
				DecapsulationKey = parameters.DecapsulationKey,
				EncapsulationKeyFilePath = parameters.EncapsulationKeyFilePath,
				DecapsulationKeyFilePath = parameters.DecapsulationKeyFilePath,
				Algorithm = parameters.Algorithm,
				AssociatedData = parameters.AssociatedData
			};
			provider.ConfirmValue();
			_cryptProviders.Add(provider);
			return this;
		}
#endif

		/// <inheritdoc />
		public IProviderRegistration AddRsa(Action<RsaProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var parameters = new RsaProviderParams();
			func.Invoke(parameters);
			parameters.ConfirmValue();

			var provider = new RsaProvider
			{
				PublicKeyXml = parameters.PublicKeyXml,
				PrivateKeyXml = parameters.PrivateKeyXml,
#if HAVE_RSA_PEM
				PublicKeyPem = parameters.PublicKeyPem,
				PrivateKeyPem = parameters.PrivateKeyPem,
#endif
				PublicKeyFilePath = parameters.PublicKeyFilePath,
				PrivateKeyFilePath = parameters.PrivateKeyFilePath,
				Padding = parameters.Padding
			};
			provider.ConfirmValue();
			_cryptProviders.Add(provider);
			return this;
		}

		/// <inheritdoc />
		public IProviderRegistration AddKeyRing(Action<KeyRingProviderParams> func)
		{
			if (func == null)
				throw new ArgumentNullException(nameof(func));

			var keyRingProvider = new KeyRingProvider();
			func.Invoke(keyRingProvider);
			keyRingProvider.ConfirmValue();
			_cryptProviders.Add(keyRingProvider);
			return this;
		}

		/// <inheritdoc />
		public bool BuildStatic()
		{
			GCrypter._cryptProviders = _cryptProviders.ToArray();
			return GCrypter.TestProviders(GCrypter._cryptProviders);
		}

		/// <inheritdoc />
		public IGCrypter Build()
		{
			var providers = _cryptProviders.ToArray();
			GCrypter.TestProviders(providers);
			return new GCrypterInstance(providers);
		}

		/// <inheritdoc />
		public IGCrypter BuildNamed(string name)
		{
			if (string.IsNullOrEmpty(name))
				throw new ArgumentNullException(nameof(name));

			var crypter = Build();
			GCrypter.Register(name, crypter);
			return crypter;
		}
	}
}
