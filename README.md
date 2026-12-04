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
using GCrypt.Signing;
```

---

## Breaking Changes in 2.0.0

- **Dropped Legacy .NET Framework Targets (`net20`, `net35`, `net40`, `net45`)**: `2.0.0` targets `.NET Standard 2.0`, `.NET Standard 2.1`, `.NET 8.0`, and `.NET 10.0`. `.NET Framework 4.6.1+` remains supported via `.NET Standard 2.0`.
- **`Base64Provider` Default Encoding (`ASCII` → `UTF-8`)**: `AddBase64()` now defaults to `Encoding.UTF8` instead of `ASCIIEncoding.ASCII` so Unicode characters round-trip without data loss. To keep the `1.x` ASCII behavior, use:
  ```csharp
  .AddBase64(b => b.Encoding = System.Text.Encoding.ASCII)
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

### Post-Quantum Hybrid Encryption
- **`AddMlKem(...)`** *(`.NET 10.0+`)*: Post-Quantum hybrid encryption combining NIST FIPS 203 **ML-KEM** (`MLKemAlgorithm.MLKem768` by default; also `MLKem512` and `MLKem1024`) with **AES-256-GCM** and optional `AssociatedData`. Supports `EncapsulationKey`/`DecapsulationKey` bytes or `EncapsulationKeyFilePath`/`DecapsulationKeyFilePath`. Generate keys with `MlKemProvider.GenerateKeyPair(MLKemAlgorithm.MLKem768)` and check OS/runtime availability with `MlKemProvider.IsSupported` (requires Windows 11/Server CNG PQC support or OpenSSL 3.5+ on Linux).

### Symmetric Encryption
- **`AddAes(...)`**: AES-256 (or 128/192) CBC with PBKDF2 key derivation, random per-message salt & IV, and Encrypt-then-MAC (`HMACSHA256`) authentication enabled by default (`UseAuthentication = true`). Supports `Key` (passphrase), `KeyBytes` (`byte[]`), or `KeyFilePath`.
- **`AddAesGcm(...)`** *(`.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0`)*: Authenticated AES-GCM with 12-byte random nonce, 16-byte tag, and optional `AssociatedData`. Supports `Key`, `KeyBytes`, or `KeyFilePath`.
- **`AddChaCha20Poly1305(...)`** *(`.NET 8.0`, `.NET 10.0`)*: Authenticated ChaCha20-Poly1305 AEAD cipher with optional `AssociatedData`. Supports `Key`, `KeyBytes`, or `KeyFilePath`.
- **`AddTripleDES(...)`**: Legacy TripleDES provider (kept for backwards compatibility).

### Asymmetric Encryption
- **`AddRsa(...)`**: RSA encryption/decryption using `RSAEncryptionPadding.OaepSHA256` by default. Supports XML keys (`PublicKeyXml`, `PrivateKeyXml`), PEM keys (`PublicKeyPem`, `PrivateKeyPem` on `.NET 8.0+`), and file paths (`PublicKeyFilePath`, `PrivateKeyFilePath`). Generate a key pair with `RsaProvider.GenerateKeyPairXml(2048)`.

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

## Supported Algorithms (Strongest to Weakest)

| Rank | Algorithm / Provider | Security Tier | How to Add / Use | Supported Frameworks |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **ML-KEM-1024 / ML-KEM-768 + AES-256-GCM** | Post-Quantum Hybrid AEAD (Strongest) | `.AddMlKem(k => { k.EncapsulationKey = pub; k.DecapsulationKey = priv; k.Algorithm = MLKemAlgorithm.MLKem768; })` | `.NET 10.0+` *(requires OS PQC support)* |
| 2 | **AES-256-GCM** | Authenticated Encryption (AEAD) | `.AddAesGcm(a => a.Key = "...")` | `.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0` |
| 3 | **ChaCha20-Poly1305** | Authenticated Encryption (AEAD) | `.AddChaCha20Poly1305(a => a.Key = "...")` | `.NET 8.0`, `.NET 10.0` |
| 4 | **AES-256-CBC + HMAC-SHA256** | Encrypt-then-MAC + PBKDF2 | `.AddAes(a => a.Key = "...")` | `.NET Standard 2.0`, `.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0` |
| 5 | **RSA-3072 / RSA-2048 (OAEP-SHA256)** | Asymmetric Encryption | `.AddRsa(r => { r.PublicKeyXml = pub; r.PrivateKeyXml = priv; })` | `.NET Standard 2.0`, `.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0` *(PEM on `.NET 8.0+`)* |
| 6 | **KeyRing** | Key Rotation Wrapper | `.AddKeyRing(k => { k.AddKey("k1", ...); k.PrimaryKeyId = "k1"; })` | `.NET Standard 2.0`, `.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0` |
| 7 | **TripleDES (ECB/CBC + MD5 KDF)** | Legacy / Weak *(avoid for new data)* | `.AddTripleDES(a => a.Key = "...")` | `.NET Standard 2.0`, `.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0` |
| 8 | **Reverse** | Obfuscation only *(not cryptographic)* | `.AddReverse(r => r.ChunkSize = 5)` | `.NET Standard 2.0`, `.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0` |

### Hashing & Encoding / Compression Helpers

| Category | Algorithm | How to Use | Supported Frameworks |
| :--- | :--- | :--- | :--- |
| **Password Hashing** | PBKDF2-SHA256 *(SHA-1 on netstandard2.0)* | `GCryptHash.Password()` | `.NET Standard 2.0+`, `.NET 8.0`, `.NET 10.0` |
| **Hashing / MAC** | SHA-512, HMAC-SHA512, SHA-256, HMAC-SHA256 | `GCryptHash.Sha512`, `GCryptHash.HmacSha512(key)`, `GCryptHash.Sha256`, `GCryptHash.HmacSha256(key)` | `.NET Standard 2.0+`, `.NET 8.0`, `.NET 10.0` |
| **Post-Quantum Signatures** | ML-DSA (FIPS 204), SLH-DSA (FIPS 205) | `GCryptSign.MlDsa(...)`, `GCryptSign.SlhDsa(...)` | `.NET 10.0+` *(requires OS PQC support)* |
| **Classical Signatures** | ECDSA (P-256/P-384/P-521), RSA-PSS (SHA-256) | `GCryptSign.Ecdsa(...)`, `GCryptSign.Rsa(...)` | `.NET Standard 2.0+`, `.NET 8.0`, `.NET 10.0` *(PEM on `.NET 8.0+`)* |
| **Compression** | Brotli / GZip | `.AddBrotli()`, `.AddGZip()` | `GZip`: All TFMs · `Brotli`: `.NET Standard 2.1`, `.NET 8.0`, `.NET 10.0` |
| **Encoding** | Base64 (UTF-8 / URL-safe), Base32, Hex | `.AddBase64(...)`, `.AddBase32(...)`, `.AddHex(...)` | `.NET Standard 2.0+`, `.NET 8.0`, `.NET 10.0` |

---

## Digital Signatures (`GCryptSign`)

```csharp
// ECDSA
var (ecPub, ecPriv) = EcdsaSigner.GenerateKeyPair();
string sig = GCryptSign.Ecdsa(ecPriv).Sign("message");
bool ok = GCryptSign.Ecdsa(ecPub).Verify("message", sig);

// RSA-PSS
var (rsaPub, rsaPriv) = RsaProvider.GenerateKeyPairXml(3072);
string rsaSig = GCryptSign.Rsa(publicKeyXml: rsaPub, privateKeyXml: rsaPriv).Sign("message");
bool rsaOk = GCryptSign.Rsa(publicKeyXml: rsaPub).Verify("message", rsaSig);

// Post-Quantum ML-DSA (.NET 10.0+)
if (MlDsaSigner.IsSupported)
{
	var (mlPub, mlPriv) = MlDsaSigner.GenerateKeyPair(MLDsaAlgorithm.MLDsa65);
	string mlSig = GCryptSign.MlDsa(publicKey: mlPub, privateKey: mlPriv).Sign("message");
	bool mlOk = GCryptSign.MlDsa(publicKey: mlPub).Verify("message", mlSig);
}

// Loading keys from files (also supported on AddAes, AddAesGcm, AddChaCha20Poly1305, AddRsa, AddMlKem)
var fileSigner = GCryptSign.RsaFromFiles("public.pem", "private.pem");
```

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

## Loading Keys from OS Storage (`ProtectedData` / `X509Store`)

You can load protected key files using Windows DPAPI (`System.Security.Cryptography.ProtectedData`) or certificates from `X509Store` and pass them directly into `GCrypt`:

### Windows DPAPI (`ProtectedData`)

```csharp
using System.Security.Cryptography;
using System.Text;

// Encrypt & save a key file once (CurrentUser or LocalMachine)
byte[] rawAesKey = RandomNumberGenerator.GetBytes(32);
byte[] protectedKey = ProtectedData.Protect(rawAesKey, optionalEntropy: null, DataProtectionScope.CurrentUser);
File.WriteAllBytes("aes.key.dpapi", protectedKey);

// Later, unprotect and pass into GCrypt
byte[] unprotectedKey = ProtectedData.Unprotect(
	File.ReadAllBytes("aes.key.dpapi"),
	optionalEntropy: null,
	DataProtectionScope.CurrentUser);

IGCrypter crypter = GCryptBuilder.Create()
	.AddAes(a => a.KeyBytes = unprotectedKey)
	.Build();
```

For RSA keys protected with DPAPI:

```csharp
string privateKeyPem = Encoding.UTF8.GetString(
	ProtectedData.Unprotect(File.ReadAllBytes("rsa.priv.dpapi"), null, DataProtectionScope.CurrentUser));

IGCrypter rsaCrypter = GCryptBuilder.Create()
	.AddRsa(r => r.PrivateKeyPem = privateKeyPem)
	.Build();
```

### Certificate Store (`X509Store`)

```csharp
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
store.Open(OpenFlags.ReadOnly);

X509Certificate2 cert = store.Certificates
	.Find(X509FindType.FindByThumbprint, "YOUR_CERT_THUMBPRINT", validOnly: false)[0];

using RSA? publicRsa = cert.GetRSAPublicKey();
using RSA? privateRsa = cert.GetRSAPrivateKey();

IGCrypter certCrypter = GCryptBuilder.Create()
	.AddRsa(r =>
	{
		r.PublicKeyPem = publicRsa?.ExportSubjectPublicKeyInfoPem();
		r.PrivateKeyPem = privateRsa?.ExportPkcs8PrivateKeyPem(); // requires exportable private key
	})
	.Build();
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
