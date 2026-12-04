using System;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace GCrypt.Extensions.DependencyInjection
{
	/// <summary>
	/// Extension methods for registering GCrypt pipelines with <see cref="IServiceCollection"/>.
	/// </summary>
	public static class GCryptServiceCollectionExtensions
	{
		/// <summary>Registers the default <see cref="IGCrypter"/> singleton pipeline.</summary>
		public static IServiceCollection AddGCrypt(
			this IServiceCollection services,
			Action<IProviderRegistration> configure)
		{
			if (services == null)
				throw new ArgumentNullException(nameof(services));
			if (configure == null)
				throw new ArgumentNullException(nameof(configure));

			var builder = GCryptBuilder.Create();
			configure(builder);
			var crypter = builder.Build();

			services.AddSingleton(crypter);
			return services;
		}

		/// <summary>Registers a named <see cref="IGCrypter"/> pipeline resolved via <see cref="IGCrypterFactory"/>.</summary>
		public static IServiceCollection AddGCrypt(
			this IServiceCollection services,
			string name,
			Action<IProviderRegistration> configure)
		{
			if (services == null)
				throw new ArgumentNullException(nameof(services));
			if (string.IsNullOrEmpty(name))
				throw new ArgumentNullException(nameof(name));
			if (configure == null)
				throw new ArgumentNullException(nameof(configure));

			var builder = GCryptBuilder.Create();
			configure(builder);
			var crypter = builder.Build();

			services.TryAddSingleton<IGCrypterFactory, GCrypterFactory>();
			services.AddSingleton(new NamedGCrypterRegistration(name, crypter));
			services.AddSingleton<IGCrypterFactory>(sp =>
			{
				var factory = new GCrypterFactory();
				foreach (var reg in sp.GetServices<NamedGCrypterRegistration>())
				{
					factory.Register(reg.Name, reg.Crypter);
				}
				return factory;
			});

			return services;
		}

		private sealed class NamedGCrypterRegistration
		{
			public string Name { get; }
			public IGCrypter Crypter { get; }

			public NamedGCrypterRegistration(string name, IGCrypter crypter)
			{
				Name = name;
				Crypter = crypter;
			}
		}
	}
}
