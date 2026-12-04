using System;
using System.Collections.Concurrent;
using System.Collections.Generic;

namespace GCrypt.Extensions.DependencyInjection
{
	/// <summary>
	/// Factory for resolving named <see cref="IGCrypter"/> pipelines registered in DI.
	/// </summary>
	public interface IGCrypterFactory
	{
		/// <summary>Gets the named <see cref="IGCrypter"/> pipeline.</summary>
		IGCrypter Get(string name);

		/// <summary>Attempts to get the named <see cref="IGCrypter"/> pipeline.</summary>
		bool TryGet(string name, out IGCrypter? crypter);
	}

	internal sealed class GCrypterFactory : IGCrypterFactory
	{
		private readonly ConcurrentDictionary<string, IGCrypter> _crypters =
			new ConcurrentDictionary<string, IGCrypter>(StringComparer.Ordinal);

		internal void Register(string name, IGCrypter crypter)
		{
			_crypters[name] = crypter;
		}

		public IGCrypter Get(string name)
		{
			if (string.IsNullOrEmpty(name))
				throw new ArgumentNullException(nameof(name));

			if (_crypters.TryGetValue(name, out var crypter))
				return crypter;

			throw new KeyNotFoundException($"No GCrypter pipeline registered with name '{name}'.");
		}

		public bool TryGet(string name, out IGCrypter? crypter)
		{
			if (string.IsNullOrEmpty(name))
			{
				crypter = null;
				return false;
			}

			return _crypters.TryGetValue(name, out crypter);
		}
	}
}
