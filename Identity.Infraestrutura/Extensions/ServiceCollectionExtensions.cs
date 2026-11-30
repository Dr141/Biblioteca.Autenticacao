using Identity.Application.Interfaces.ServicesIdentity;
using Identity.Application.Services;
using Identity.Domain.Enums;
using Identity.Domain.Interfaces;
using Identity.Infraestrutura.Configurations;
using Identity.Infraestrutura.Context;
using Identity.Infraestrutura.Gateways;
using Identity.Infraestrutura.PolicyRequirements;
using Identity.Infraestrutura.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace Identity.Infraestrutura.Extensions;

/// <summary>
/// Métodos de extensão para registro dos serviços da Biblioteca de Autenticação no container de DI.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registra o contexto de identidade, ASP.NET Core Identity, autenticação JWT Bearer,
    /// políticas de autorização e serviços da aplicação.
    /// </summary>
    /// <param name="services">Coleção de serviços do container de DI.</param>
    /// <param name="configuration">Configuração da aplicação.</param>
    /// <param name="configureJwtOptions">Ação opcional para configurar <see cref="JwtOptions"/>.</param>
    /// <param name="configureDbContext">Ação opcional para sobrescrever a configuração do <see cref="IdentityDataContext"/>.</param>
    /// <returns>A própria instância de <see cref="IServiceCollection"/> para encadeamento.</returns>
    public static IServiceCollection AddBibliotecaAutenticacao(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<JwtOptions>? configureJwtOptions = null,
        Action<DbContextOptionsBuilder>? configureDbContext = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        services.TryAddSingleton(TimeProvider.System);

        if (configureDbContext is not null)
        {
            services.AddDbContext<IdentityDataContext>(configureDbContext);
        }
        else
        {
            var connectionString = configuration.GetConnectionString("DefaultConnection");
            services.AddDbContext<IdentityDataContext>(options =>
                options.UseNpgsql(connectionString));
        }

        services.AddIdentity<IdentityUser, IdentityRole>(options =>
        {
            options.Password.RequireDigit = true;
            options.Password.RequireLowercase = true;
            options.Password.RequireNonAlphanumeric = true;
            options.Password.RequireUppercase = true;
            options.Password.RequiredLength = 6;
        })
        .AddEntityFrameworkStores<IdentityDataContext>()
        .AddDefaultTokenProviders();

        services.Configure<JwtOptions>(configuration.GetSection(nameof(JwtOptions)));
        if (configureJwtOptions is not null)
        {
            services.PostConfigure(configureJwtOptions);
        }

        services.AddAuthentication(options =>
        {
            options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
            options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
        })
        .AddJwtBearer();

        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<IOptions<JwtOptions>>((jwtBearerOptions, jwtOptionsAccessor) =>
            {
                var jwtOptions = jwtOptionsAccessor.Value;
                jwtBearerOptions.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = !string.IsNullOrWhiteSpace(jwtOptions.Issuer),
                    ValidIssuer = jwtOptions.Issuer,
                    ValidateAudience = !string.IsNullOrWhiteSpace(jwtOptions.Audience),
                    ValidAudience = jwtOptions.Audience,
                    ValidateIssuerSigningKey = jwtOptions.SigningCredentials?.Key is not null,
                    IssuerSigningKey = jwtOptions.SigningCredentials?.Key,
                    RequireExpirationTime = true,
                    ValidateLifetime = true,
                    ClockSkew = TimeSpan.Zero
                };
            });

        services.AddAuthorizationBuilder()
            .AddPolicy(nameof(PoliticaAcesso.HorarioComercial), policy =>
                policy.Requirements.Add(new HorarioComercialRequirement()));

        services.AddSingleton<IAuthorizationHandler, HorarioComercialHandler>();
        services.AddScoped<IUsuarioIdentityGateway, UsuarioIdentityGateway>();
        services.AddScoped<ITokenGenerator, JwtTokenGenerator>();
        services.AddScoped<IIdentityService, IdentityApplicationService>();

        return services;
    }
}
