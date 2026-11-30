using Identity.Application.Interfaces.ServicesIdentity;
using Identity.Application.Services;
using Identity.Domain.Enums;
using Identity.Domain.Interfaces;
using Identity.Infraestrutura.Configurations;
using Identity.Infraestrutura.Context;
using Identity.Infraestrutura.Extensions;
using Identity.Infraestrutura.Gateways;
using Identity.Infraestrutura.PolicyRequirements;
using Identity.Infraestrutura.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using System.Text;

namespace Identity.Infraestrutura.Test.Extensions;

[TestClass]
public class ServiceCollectionExtensionsTests
{
    [TestMethod]
    public async Task AddBibliotecaAutenticacao_DeveRegistrarTodosOsServicosEPoliticas()
    {
        var securityKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("A494384E-8732-434C-AC6A-1D0E3396B981-NET10-SECRET"));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["JwtOptions:Issuer"] = "https://issuer.app",
                ["JwtOptions:Audience"] = "https://audience.app",
                ["JwtOptions:AccessTokenExpiration"] = "3600",
                ["JwtOptions:RefreshTokenExpiration"] = "10800"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();

        services.AddBibliotecaAutenticacao(
            configuration,
            configureJwtOptions: options =>
            {
                options.SigningCredentials = new SigningCredentials(securityKey, SecurityAlgorithms.HmacSha256);
            },
            configureDbContext: options =>
            {
                options.UseInMemoryDatabase($"ExtensionsTest_{Guid.NewGuid():N}");
            });

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        var scopedProvider = scope.ServiceProvider;

        Assert.IsInstanceOfType<IdentityApplicationService>(scopedProvider.GetRequiredService<IIdentityService>());
        Assert.IsInstanceOfType<UsuarioIdentityGateway>(scopedProvider.GetRequiredService<IUsuarioIdentityGateway>());
        Assert.IsInstanceOfType<JwtTokenGenerator>(scopedProvider.GetRequiredService<ITokenGenerator>());
        Assert.IsNotNull(scopedProvider.GetRequiredService<IdentityDataContext>());
        Assert.AreSame(TimeProvider.System, scopedProvider.GetRequiredService<TimeProvider>());

        var jwtOptions = scopedProvider.GetRequiredService<IOptions<JwtOptions>>().Value;
        Assert.AreEqual("https://issuer.app", jwtOptions.Issuer);
        Assert.AreEqual("https://audience.app", jwtOptions.Audience);
        Assert.IsNotNull(jwtOptions.SigningCredentials);

        var jwtBearerOptions = scopedProvider
            .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(JwtBearerDefaults.AuthenticationScheme);
        Assert.AreEqual("https://issuer.app", jwtBearerOptions.TokenValidationParameters.ValidIssuer);
        Assert.AreEqual("https://audience.app", jwtBearerOptions.TokenValidationParameters.ValidAudience);
        Assert.AreSame(securityKey, jwtBearerOptions.TokenValidationParameters.IssuerSigningKey);

        var policyProvider = scopedProvider.GetRequiredService<IAuthorizationPolicyProvider>();
        var policy = await policyProvider.GetPolicyAsync(nameof(PoliticaAcesso.HorarioComercial));
        Assert.IsNotNull(policy);
        Assert.IsTrue(policy.Requirements.OfType<HorarioComercialRequirement>().Any());
    }
}
