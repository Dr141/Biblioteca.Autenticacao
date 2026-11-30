using Identity.Domain.Entities;
using Identity.Domain.Enums;
using Identity.Domain.ValueObjects;
using Identity.Infraestrutura.Configurations;
using Identity.Infraestrutura.Context;
using Identity.Infraestrutura.Services;
using Identity.Infraestrutura.Test.TestHelpers;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace Identity.Infraestrutura.Test.Services;

[TestClass]
public class JwtTokenGeneratorTests
{
    private const string SigningKeySecret = "A494384E-8732-434C-AC6A-1D0E3396B981-NET10-SECRET";

    [TestMethod]
    public async Task GerarTokensAsync_DeveGerarAccessERefreshTokensComClaimsEpochUtc()
    {
        var fixedUtc = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var fakeTimeProvider = new FakeTimeProvider(fixedUtc);
        var securityKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SigningKeySecret));

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDbContext<IdentityDataContext>(o => o.UseInMemoryDatabase($"JwtGen_{Guid.NewGuid():N}"));
        services.AddIdentity<IdentityUser, IdentityRole>()
            .AddEntityFrameworkStores<IdentityDataContext>()
            .AddDefaultTokenProviders();

        using var provider = services.BuildServiceProvider();
        var userManager = provider.GetRequiredService<UserManager<IdentityUser>>();
        var roleManager = provider.GetRequiredService<RoleManager<IdentityRole>>();

        var userId = Guid.NewGuid();
        var identityUser = new IdentityUser
        {
            Id = userId.ToString(),
            UserName = "usuario@teste.com",
            Email = "usuario@teste.com",
            EmailConfirmed = true
        };
        await userManager.CreateAsync(identityUser, "Ci102030a@");
        await roleManager.CreateAsync(new IdentityRole(nameof(RoleUsuario.Administrador)));
        await userManager.AddToRoleAsync(identityUser, nameof(RoleUsuario.Administrador));
        await userManager.AddClaimAsync(identityUser, new Claim(nameof(TipoClaim.Consulta), "true"));

        var jwtOptions = Options.Create(new JwtOptions
        {
            Issuer = "https://issuer.teste",
            Audience = "https://audience.teste",
            SigningCredentials = new SigningCredentials(securityKey, SecurityAlgorithms.HmacSha256),
            AccessTokenExpiration = 1800,
            RefreshTokenExpiration = 7200
        });

        var generator = new JwtTokenGenerator(jwtOptions, userManager, fakeTimeProvider);
        var usuario = new Usuario(
            userId,
            Email.Criar("usuario@teste.com").Valor!,
            emailConfirmado: true,
            roles: [RoleUsuario.Administrador]);

        var tokenPair = await generator.GerarTokensAsync(usuario);

        Assert.AreEqual(fixedUtc.UtcDateTime.AddSeconds(1800), tokenPair.AccessTokenExpiresAtUtc);
        Assert.AreEqual(fixedUtc.UtcDateTime.AddSeconds(7200), tokenPair.RefreshTokenExpiresAtUtc);

        var handler = new JwtSecurityTokenHandler();
        var accessJwt = handler.ReadJwtToken(tokenPair.AccessToken);
        var refreshJwt = handler.ReadJwtToken(tokenPair.RefreshToken);

        var expectedEpoch = EpochTime.GetIntDate(fixedUtc.UtcDateTime).ToString(CultureInfo.InvariantCulture);

        Assert.AreEqual(expectedEpoch, accessJwt.Claims.First(c => c.Type == JwtRegisteredClaimNames.Nbf).Value);
        Assert.AreEqual(expectedEpoch, accessJwt.Claims.First(c => c.Type == JwtRegisteredClaimNames.Iat).Value);
        Assert.AreEqual(userId.ToString(), accessJwt.Claims.First(c => c.Type == JwtRegisteredClaimNames.Sub).Value);
        Assert.AreEqual("usuario@teste.com", accessJwt.Claims.First(c => c.Type == JwtRegisteredClaimNames.Email).Value);
        Assert.IsTrue(accessJwt.Claims.Any(c => c.Type == "role" && c.Value == nameof(RoleUsuario.Administrador)));
        Assert.IsTrue(accessJwt.Claims.Any(c => c.Type == nameof(TipoClaim.Consulta) && c.Value == "true"));

        Assert.AreEqual(expectedEpoch, refreshJwt.Claims.First(c => c.Type == JwtRegisteredClaimNames.Nbf).Value);
        Assert.AreEqual(expectedEpoch, refreshJwt.Claims.First(c => c.Type == JwtRegisteredClaimNames.Iat).Value);
        Assert.IsFalse(refreshJwt.Claims.Any(c => c.Type == "role"));
        Assert.IsFalse(refreshJwt.Claims.Any(c => c.Type == nameof(TipoClaim.Consulta)));
    }
}
