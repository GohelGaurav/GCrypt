# GCrypt

[![NuGet version (GCrypt)](https://img.shields.io/nuget/v/GCrypt)](https://www.nuget.org/packages/gcrypt/)
![NuGet Downloads](https://img.shields.io/nuget/dt/gcrypt)

A modern, extensible .NET encryption, hashing, and encoding pipeline library targeting `.NET Standard 2.0`, `.NET Standard 2.1`, `.NET 8.0`, and `.NET 10.0`.

## Installation

Install via NuGet Package Manager or the .NET CLI:

```bash
dotnet add package GCrypt
```

For ASP.NET Core / `Microsoft.Extensions.DependencyInjection` integration:

```bash
dotnet add package GCrypt.Extensions.DependencyInjection
```

Add the namespace:

```csharp
using GCrypt;
using GCrypt.Hashing;
using GCrypt.Providers;
```

---

## Quick Start

### Instance-Based Pipeline (Recommended)

```csharp
IGCrypter crypter = GCryptBuilder.Create()
	.AddAes(a => a.Key = "your-strong-passphrase")
	.Build();

string encrypted = crypter.Encrypt("Hello GCrypt!");
string decrypted = crypter.Decrypt(encrypted);
```

### Static Global Pipeline

```csharp
// Once in Program.cs or Startup.cs
GCryptBuilder.Create()
	.AddAes(a => a.Key = "your-strong-passphrase")
	.BuildStatic();

// Anywhere in your application
string encrypted = GCrypter.Encrypt("Hello GCrypt!");
string decrypted = GCrypter.Decrypt(encrypted);
```

### Named Pipelines

Configure and resolve multiple independent pipelines by name:

```csharp
GCryptBuilder.Create()
	.AddAes(a => a.Key = "database-key")
	.BuildNamed("db");

GCryptBuilder.Create()
	.AddBase64(b => b.UrlSafe = true)
	.BuildNamed("tokens");

string dbCipher = GCrypter.Get("db").Encrypt("sensitive-column");
string token = GCrypter.Get("tokens").Encrypt("user-123");
```

---

## Dependency Injection (`GCrypt.Extensions.DependencyInjection`)

```csharp
using GCrypt.Extensions.DependencyInjection;

// Default singleton IGCrypter
services.AddGCrypt(builder => builder
	.AddAes(a => a.Key = "app-secret"));

// Named pipelines resolved via IGCrypterFactory
services.AddGCrypt("tokens", builder => builder
	.AddBase64(b => b.UrlSafe = true));
```

Inject `IGCrypter` or `IGCrypterFactory`:

```csharp
public class MyService
{
	private readonly IGCrypter _crypter;
	private readonly IGCrypter _tokenCrypter;

	public MyService(IGCrypter crypter, IGCrypterFactory factory)
	{
		_crypter = crypter;
		_tokenCrypter = factory.Get("tokens");
	}
}
```

---

## Stacking Multiple Providers

Providers execute in registration order on `Encrypt` and in reverse order on `Decrypt`:

```csharp
IGCrypter crypter = GCryptBuilder.Create()
	.AddGZip()
	.AddAes(a => a.Key = "your-strong-passphrase")
	.AddBase64(b => b.UrlSafe = true)
	.Build();
```

---

## Built-in Providers

### Symmetric Encryption
- **`AddAes(...)`**: AES-256 (or 128/192) CBC with PBKDF2 key derivation, random per-message salt & IV, and Encrypt-then-MAC (`HMACSHA256`) authentication enabled by default (`UseAuthentication = true`). Supports `Key` (passphrase) or `KeyBytes` (`byte[]`).
- **`AddAesGcm(...)`** *(`.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0`)*: Authenticated AES-GCM with 12-byte random nonce, 16-byte tag, and optional `AssociatedData`.
- **`AddChaCha20Poly1305(...)`** *(`.NET 8.0`, `.NET 10.0`)*: Authenticated ChaCha20-Poly1305 AEAD cipher with optional `AssociatedData`.
- **`AddTripleDES(...)`**: Legacy TripleDES provider (kept for backwards compatibility).

### Asymmetric Encryption
- **`AddRsa(...)`**: RSA encryption/decryption using `RSAEncryptionPadding.OaepSHA256` by default. Supports XML keys (`PublicKeyXml`, `PrivateKeyXml`) and PEM keys (`PublicKeyPem`, `PrivateKeyPem` on `.NET 8.0+`). Generate a key pair with `RsaProvider.GenerateKeyPairXml(2048)`.

### Key Rotation
- **`AddKeyRing(...)`**: Tags ciphertext with a key ID (`v1:<keyId>:<payload>` for strings, `GKR1` header for `byte[]`) so you can rotate `PrimaryKeyId` while continuing to decrypt data encrypted with retired keys:

```csharp
IGCrypter crypter = GCryptBuilder.Create()
	.AddKeyRing(k =>
	{
		k.AddKey("k1", new AesProvider("old-passphrase"));
		k.AddKey("k2", new AesProvider("new-passphrase"));
		k.PrimaryKeyId = "k2";
	})
	.Build();
```

### Encoding, Compression & Obfuscation
- **`AddBase64()` / `AddBase64(b => ...)`**: UTF-8 by default (configurable `Encoding`), with optional `UrlSafe` (`-`/`_`) and `StripPadding`.
- **`AddHex()` / `AddHex(h => h.Uppercase = true)`**: Hexadecimal encoding/decoding.
- **`AddBase32()` / `AddBase32(b => b.StripPadding = true)`**: RFC 4648 Base32 encoding/decoding.
- **`AddGZip()`**: GZip compression/decompression.
- **`AddBrotli()`** *(`.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0`)*: Brotli compression/decompression.
- **`AddReverse(r => r.ChunkSize = 5)`**: Reverses the string as a whole (`ChunkSize = 0`) or in fixed-size chunks.

---

## Byte Arrays, Streams & Files

`IGCrypter` (and `GCrypter`) support binary, stream, async stream, and file operations directly:

```csharp
// Byte arrays
byte[] cipherBytes = crypter.Encrypt(plainBytes);
byte[] plainBytesBack = crypter.Decrypt(cipherBytes);

// Streams (sync & async)
await crypter.EncryptAsync(inputStream, encryptedStream);
await crypter.DecryptAsync(encryptedStream, decryptedStream);

// Files (sync & async)
await crypter.EncryptFileAsync("secret.txt", "secret.txt.gcrypt");
await crypter.DecryptFileAsync("secret.txt.gcrypt", "secret.restored.txt");
```

---

## Hashing, HMAC & Password Hashing

Use `GCryptHash` for one-way hashing and constant-time verification:

```csharp
// SHA-256 / SHA-512
string hash = GCryptHash.Sha256.Hash("hello");
bool valid = GCryptHash.Sha256.Verify("hello", hash);

// HMAC-SHA256 / HMAC-SHA512
var hmac = GCryptHash.HmacSha256("my-secret-key");
string mac = hmac.Hash("payload");
bool macValid = hmac.Verify("payload", mac);

// Salted PBKDF2 password hashing
var passwordHasher = GCryptHash.Password(); // 100,000 iterations by default
string storedHash = passwordHasher.Hash("P@ssw0rd!");
bool passwordOk = passwordHasher.Verify("P@ssw0rd!", storedHash);
```

---

## Create Your Own Providers

Implement `IGCryptProvider` for string-only providers, or inherit `BinaryGCryptProviderBase` (implementing `IBinaryGCryptProvider` and `IStreamGCryptProvider`) for binary/stream support:

```csharp
public class MyProvider : IGCryptProvider
{
	public string Config { get; set; } = string.Empty;

	public string Encrypt(string originalString)
	{
		// Custom encryption logic
		return originalString;
	}

	public string Decrypt(string encryptedString)
	{
		// Custom decryption logic
		return encryptedString;
	}
}
```

Register it in the builder:

```csharp
IGCrypter crypter = GCryptBuilder.Create()
	.AddReverse(a => a.ChunkSize = 5)
	.Add<MyProvider>(a => a.Config = "Some Config")
	.Build();
```
