# GCrypt.Extensions.DependencyInjection

Dependency Injection (`Microsoft.Extensions.DependencyInjection`) extensions for [GCrypt](https://www.nuget.org/packages/GCrypt/).

Targets `.NET Standard 2.0`, `.NET 8.0`, and `.NET 10.0`.

## Installation

```bash
dotnet add package GCrypt.Extensions.DependencyInjection
```

## Usage

### Register a Default `IGCrypter`

In `Program.cs` or `Startup.cs`:

```csharp
using GCrypt;
using GCrypt.Extensions.DependencyInjection;

builder.Services.AddGCrypt(crypt => crypt
	.AddAes(a => a.Key = builder.Configuration["GCrypt:Key"]));
```

Inject `IGCrypter` anywhere:

```csharp
public class SecretsService
{
	private readonly IGCrypter _crypter;

	public SecretsService(IGCrypter crypter)
	{
		_crypter = crypter;
	}

	public string Protect(string plaintext) => _crypter.Encrypt(plaintext);
	public string Unprotect(string ciphertext) => _crypter.Decrypt(ciphertext);
}
```

### Register Named Pipelines (`IGCrypterFactory`)

Register multiple independent pipelines by name:

```csharp
builder.Services.AddGCrypt("database", crypt => crypt
	.AddAes(a => a.Key = "db-column-key"));

builder.Services.AddGCrypt("tokens", crypt => crypt
	.AddGZip()
	.AddAes(a => a.Key = "token-key")
	.AddBase64(b => b.UrlSafe = true));
```

Resolve them via `IGCrypterFactory`:

```csharp
public class TokenService
{
	private readonly IGCrypter _tokenCrypter;

	public TokenService(IGCrypterFactory factory)
	{
		_tokenCrypter = factory.Get("tokens");
	}

	public string CreateToken(string payload) => _tokenCrypter.Encrypt(payload);
}
```
