using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using GCrypt.Extensions.DependencyInjection;
using GCrypt.Hashing;
using GCrypt.Providers;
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
	}
}
