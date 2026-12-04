using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using GCrypt.Extensions.DependencyInjection;
using GCrypt.Hashing;
using GCrypt.Providers;
using GCrypt.Signing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace GCrypt.Tests
{
	public class GCryptTests
	{
		[Fact]
		public void AesProvider_RoundTrip_StringAndBytes()
		{
			var crypter = GCryptBuilder.Create()
				.AddAes(a => a.Key = "super-secret-passphrase")
				.Build();

			const string input = "Hello GCrypt! 🔐 Unicode: café";
			var encrypted = crypter.Encrypt(input);
			var decrypted = crypter.Decrypt(encrypted);
			Assert.Equal(input, decrypted);

			var raw = Encoding.UTF8.GetBytes(input);
			var encBytes = crypter.Encrypt(raw);
			var decBytes = crypter.Decrypt(encBytes);
			Assert.Equal(raw, decBytes);
		}

		[Fact]
		public void AesProvider_TamperedCiphertext_ThrowsCryptographicException()
		{
			var crypter = GCryptBuilder.Create()
				.AddAes(a => a.Key = "secret-key")
				.Build();

			var encBytes = crypter.Encrypt(Encoding.UTF8.GetBytes("sensitive"));
			encBytes[encBytes.Length - 1] ^= 0xFF;

			Assert.Throws<CryptographicException>(() => crypter.Decrypt(encBytes));
		}

		[Fact]
		public void AesGcmProvider_RoundTrip_WithAssociatedData()
		{
			var aad = Encoding.UTF8.GetBytes("context-header");
			var crypter = GCryptBuilder.Create()
				.AddAesGcm(a =>
				{
					a.Key = "gcm-passphrase";
					a.AssociatedData = aad;
				})
				.Build();

			const string input = "Authenticated payload 🚀";
			var encrypted = crypter.Encrypt(input);
			Assert.Equal(input, crypter.Decrypt(encrypted));
		}

		[Fact]
		public void ChaCha20Poly1305Provider_RoundTrip()
		{
			var crypter = GCryptBuilder.Create()
				.AddChaCha20Poly1305(a => a.Key = "chacha-secret")
				.Build();

			const string input = "Fast modern AEAD";
			var encrypted = crypter.Encrypt(input);
			Assert.Equal(input, crypter.Decrypt(encrypted));
		}

		[Fact]
		public void RsaProvider_RoundTrip()
		{
			var (pubXml, privXml) = RsaProvider.GenerateKeyPairXml(2048);

			var encryptor = GCryptBuilder.Create()
				.AddRsa(a =>
				{
					a.PublicKeyXml = pubXml;
					a.PrivateKeyXml = privXml;
				})
				.Build();

			const string input = "RSA secret";
			var encrypted = encryptor.Encrypt(input);
			Assert.Equal(input, encryptor.Decrypt(encrypted));
		}

#if NET10_0_OR_GREATER
		[Fact]
		public void MlKemProvider_RoundTrip_WhenSupported()
		{
			if (!MlKemProvider.IsSupported)
				return;

			var (encapKey, decapKey) = MlKemProvider.GenerateKeyPair(MLKemAlgorithm.MLKem768);
			var crypter = GCryptBuilder.Create()
				.AddMlKem(k =>
				{
					k.EncapsulationKey = encapKey;
					k.DecapsulationKey = decapKey;
					k.Algorithm = MLKemAlgorithm.MLKem768;
				})
				.Build();

			const string input = "Post-quantum ML-KEM-768 secret 🛡️";
			var encrypted = crypter.Encrypt(input);
			Assert.Equal(input, crypter.Decrypt(encrypted));
		}
#endif

		[Fact]
		public void KeyRingProvider_SupportsKeyRotation()
		{
			var oldKey = new AesProvider("old-key-2024");
			var newKey = new AesProvider("new-key-2026");

			var oldCrypter = GCryptBuilder.Create()
				.AddKeyRing(k =>
				{
					k.AddKey("k1", oldKey);
					k.PrimaryKeyId = "k1";
				})
				.Build();

			var legacyCiphertext = oldCrypter.Encrypt("legacy-data");

			var rotatedCrypter = GCryptBuilder.Create()
				.AddKeyRing(k =>
				{
					k.AddKey("k1", oldKey);
					k.AddKey("k2", newKey);
					k.PrimaryKeyId = "k2";
				})
				.Build();

			Assert.Equal("legacy-data", rotatedCrypter.Decrypt(legacyCiphertext));
			var newCiphertext = rotatedCrypter.Encrypt("fresh-data");
			Assert.StartsWith("v1:k2:", newCiphertext, StringComparison.Ordinal);
			Assert.Equal("fresh-data", rotatedCrypter.Decrypt(newCiphertext));
		}

		[Fact]
		public void EncodingAndCompression_Providers_RoundTrip()
		{
			var crypter = GCryptBuilder.Create()
				.AddGZip()
				.AddBrotli()
				.AddBase32()
				.AddHex(h => h.Uppercase = true)
				.AddBase64(b => b.UrlSafe = true)
				.Build();

			const string input = "Repeated text repeated text repeated text 🌍";
			var encrypted = crypter.Encrypt(input);
			Assert.Equal(input, crypter.Decrypt(encrypted));
		}

		[Fact]
		public async Task StreamAndAsync_RoundTrip()
		{
			var crypter = GCryptBuilder.Create()
				.AddAes(a => a.Key = "stream-key")
				.Build();

			var data = Encoding.UTF8.GetBytes("Stream encryption payload");
			using var input = new MemoryStream(data);
			using var encryptedStream = new MemoryStream();
			await crypter.EncryptAsync(input, encryptedStream);

			encryptedStream.Position = 0;
			using var decryptedStream = new MemoryStream();
			await crypter.DecryptAsync(encryptedStream, decryptedStream);

			Assert.Equal(data, decryptedStream.ToArray());
		}

		[Fact]
		public void Hashing_Sha_Hmac_Password_Verify()
		{
			var sha = GCryptHash.Sha256.Hash("hello");
			Assert.True(GCryptHash.Sha256.Verify("hello", sha));
			Assert.False(GCryptHash.Sha256.Verify("world", sha));

			var hmac = GCryptHash.HmacSha256("my-secret");
			var sig = hmac.Hash("payload");
			Assert.True(hmac.Verify("payload", sig));
			Assert.False(hmac.Verify("tampered", sig));

			var pwdHasher = GCryptHash.Password(iterations: 10_000);
			var hashedPwd = pwdHasher.Hash("P@ssw0rd!");
			Assert.True(pwdHasher.Verify("P@ssw0rd!", hashedPwd));
			Assert.False(pwdHasher.Verify("wrong", hashedPwd));
		}

		[Fact]
		public void DependencyInjection_DefaultAndNamedPipelines()
		{
			var services = new ServiceCollection();
			services.AddGCrypt(b => b.AddAes(a => a.Key = "default-key"));
			services.AddGCrypt("tokens", b => b.AddBase64(p => p.UrlSafe = true));

			using var provider = services.BuildServiceProvider();
			var defaultCrypter = provider.GetRequiredService<IGCrypter>();
			var factory = provider.GetRequiredService<IGCrypterFactory>();
			var tokenCrypter = factory.Get("tokens");

			Assert.Equal("abc", defaultCrypter.Decrypt(defaultCrypter.Encrypt("abc")));
			Assert.Equal("xyz", tokenCrypter.Decrypt(tokenCrypter.Encrypt("xyz")));
		}

		[Fact]
		public void Signing_RsaAndEcdsa_Verify()
		{
			var (rsaPub, rsaPriv) = RsaProvider.GenerateKeyPairXml(2048);
			var rsaSigner = GCryptSign.Rsa(publicKeyXml: rsaPub, privateKeyXml: rsaPriv);
			var rsaSig = rsaSigner.Sign("contract-payload");
			Assert.True(rsaSigner.Verify("contract-payload", rsaSig));
			Assert.False(rsaSigner.Verify("tampered-payload", rsaSig));

			var (ecPub, ecPriv) = EcdsaSigner.GenerateKeyPair();
			var ecSigner = GCryptSign.Ecdsa(ecPriv);
			var ecVerifier = GCryptSign.Ecdsa(ecPub);
			var ecSig = ecSigner.Sign("ecdsa-payload");
			Assert.True(ecVerifier.Verify("ecdsa-payload", ecSig));
			Assert.False(ecVerifier.Verify("tampered", ecSig));
		}

#if NET10_0_OR_GREATER
		[Fact]
		public void Signing_MlDsaAndSlhDsa_WhenSupported()
		{
			if (MlDsaSigner.IsSupported)
			{
				var (pub, priv) = MlDsaSigner.GenerateKeyPair(MLDsaAlgorithm.MLDsa65);
				var signer = GCryptSign.MlDsa(publicKey: pub, privateKey: priv);
				var sig = signer.Sign("pqc-mldsa-payload");
				Assert.True(signer.Verify("pqc-mldsa-payload", sig));
				Assert.False(signer.Verify("tampered", sig));
			}

#pragma warning disable SYSLIB5006
			if (SlhDsaSigner.IsSupported)
			{
				var (pub, priv) = SlhDsaSigner.GenerateKeyPair(SlhDsaAlgorithm.SlhDsaSha2_128s);
				var signer = GCryptSign.SlhDsa(publicKey: pub, privateKey: priv);
				var sig = signer.Sign("pqc-slhdsa-payload");
				Assert.True(signer.Verify("pqc-slhdsa-payload", sig));
				Assert.False(signer.Verify("tampered", sig));
			}
#pragma warning restore SYSLIB5006
		}
#endif

		[Fact]
		public void KeyFilePaths_AesRsaAndSigning_RoundTrip()
		{
			var tempDir = Path.Combine(Path.GetTempPath(), "gcrypt_keyfile_tests_" + Guid.NewGuid().ToString("N"));
			Directory.CreateDirectory(tempDir);
			try
			{
				// AES raw key file
				var aesKeyPath = Path.Combine(tempDir, "aes.key");
				File.WriteAllBytes(aesKeyPath, new byte[32]);
				var aesCrypter = GCryptBuilder.Create().AddAes(a => a.KeyFilePath = aesKeyPath).Build();
				Assert.Equal("keyfile-aes", aesCrypter.Decrypt(aesCrypter.Encrypt("keyfile-aes")));

				// RSA XML key files
				var (rsaPub, rsaPriv) = RsaProvider.GenerateKeyPairXml(2048);
				var rsaPubPath = Path.Combine(tempDir, "rsa.pub.xml");
				var rsaPrivPath = Path.Combine(tempDir, "rsa.priv.xml");
				File.WriteAllText(rsaPubPath, rsaPub);
				File.WriteAllText(rsaPrivPath, rsaPriv);

				var rsaCrypter = GCryptBuilder.Create()
					.AddRsa(r =>
					{
						r.PublicKeyFilePath = rsaPubPath;
						r.PrivateKeyFilePath = rsaPrivPath;
					})
					.Build();
				Assert.Equal("keyfile-rsa", rsaCrypter.Decrypt(rsaCrypter.Encrypt("keyfile-rsa")));

				var rsaSigner = GCryptSign.RsaFromFiles(rsaPubPath, rsaPrivPath);
				var sig = rsaSigner.Sign("file-signed");
				Assert.True(rsaSigner.Verify("file-signed", sig));

				// ECDSA PEM key files
				var (ecPubPem, ecPrivPem) = EcdsaSigner.GenerateKeyPairPem();
				var ecPubPath = Path.Combine(tempDir, "ec.pub.pem");
				var ecPrivPath = Path.Combine(tempDir, "ec.priv.pem");
				File.WriteAllText(ecPubPath, ecPubPem);
				File.WriteAllText(ecPrivPath, ecPrivPem);

				var ecSigner = GCryptSign.EcdsaFromFiles(ecPubPath, ecPrivPath);
				var ecSig = ecSigner.Sign("ec-file-signed");
				Assert.True(ecSigner.Verify("ec-file-signed", ecSig));

#if NET10_0_OR_GREATER
				if (MlKemProvider.IsSupported)
				{
					var (encapKey, decapKey) = MlKemProvider.GenerateKeyPair(MLKemAlgorithm.MLKem768);
					var encapPath = Path.Combine(tempDir, "mlkem.pub");
					var decapPath = Path.Combine(tempDir, "mlkem.priv");
					File.WriteAllBytes(encapPath, encapKey);
					File.WriteAllBytes(decapPath, decapKey);

					var mlKemCrypter = GCryptBuilder.Create()
						.AddMlKem(k =>
						{
							k.EncapsulationKeyFilePath = encapPath;
							k.DecapsulationKeyFilePath = decapPath;
						})
						.Build();
					Assert.Equal("keyfile-mlkem", mlKemCrypter.Decrypt(mlKemCrypter.Encrypt("keyfile-mlkem")));
				}
#endif
			}
			finally
			{
				if (Directory.Exists(tempDir))
					Directory.Delete(tempDir, recursive: true);
			}
		}
	}
}
