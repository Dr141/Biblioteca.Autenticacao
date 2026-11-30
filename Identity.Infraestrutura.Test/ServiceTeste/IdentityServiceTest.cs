using Identity.Application.DTOs.Request;
using Identity.Application.Enums;
using Identity.Application.Interfaces.ServicesIdentity;
using Identity.Infraestrutura.Context;
using Identity.Infraestrutura.Extensions;
using Identity.Infraestrutura.Test.Extension;
using Identity.Infraestrutura.Test.Interface;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Text;

namespace Identity.Infraestrutura.Test.ServiceTeste;

[TestClass]
public class IdentityServiceTest : IIdentityServiceTest
{
    private const string SigningKeySecret = "A494384E-8732-434C-AC6A-1D0E3396B981-NET10-SECRET-KEY-MIN-64-BYTES-HS512";
    private ServiceProvider _serviceProvider = null!;
    private IIdentityService _identityService = null!;
    private SymmetricSecurityKey _securityKey = null!;

    [TestInitialize]
    public void Setup()
    {
        var databaseName = $"IdentityAuthentication_{Guid.NewGuid():N}";
        _securityKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SigningKeySecret));

        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["JwtOptions:Issuer"] = "http://localhost",
                ["JwtOptions:Audience"] = "Audience",
                ["JwtOptions:AccessTokenExpiration"] = "3600",
                ["JwtOptions:RefreshTokenExpiration"] = "10800"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();

        var httpContextAccessor = new HttpContextAccessor();
        services.AddSingleton<IHttpContextAccessor>(httpContextAccessor);

        services.AddBibliotecaAutenticacao(
            configuration,
            configureJwtOptions: options =>
            {
                options.SigningCredentials = new SigningCredentials(_securityKey, SecurityAlgorithms.HmacSha512);
            },
            configureDbContext: options =>
            {
                options.UseInMemoryDatabase(databaseName);
            });

        _serviceProvider = services.BuildServiceProvider();

        httpContextAccessor.HttpContext = new DefaultHttpContext
        {
            RequestServices = _serviceProvider
        };

        var context = _serviceProvider.GetRequiredService<IdentityDataContext>();
        context.Database.EnsureCreated();

        _identityService = _serviceProvider.GetRequiredService<IIdentityService>();
    }

    [TestCleanup]
    public void Cleanup()
    {
        _serviceProvider.Dispose();
    }

    [TestMethod]
    public async Task CadastrarUsuarioTest()
    {
        var usuarioCadastroRequest = new UsuarioCadastroRequest
        {
            Email = "Teste@teste.com",
            Senha = "Ci102030a@",
            SenhaConfirmacao = "Ci102030a@"
        };

        var result = await _identityService.CadastrarUsuario(usuarioCadastroRequest);

        Assert.IsNotNull(result);
        Assert.IsTrue(result.Sucesso);
        Assert.AreEqual(0, result.Erros.Count);
    }

    [TestMethod]
    public async Task LoginTest()
    {
        await _identityService.CasdastraUsuarios();

        var usuarioLoginRequest = new UsuarioLoginRequest
        {
            Email = "Teste@teste.com",
            Senha = "Ci102030a@"
        };

        var result = await _identityService.Login(usuarioLoginRequest);

        Assert.IsNotNull(result);
        Assert.IsTrue(result.Sucesso, string.Join("; ", result.Erros));
        Assert.IsFalse(string.IsNullOrWhiteSpace(result.AccessToken));
        Assert.IsFalse(string.IsNullOrWhiteSpace(result.RefreshToken));

        var handler = new JwtSecurityTokenHandler();
        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = "http://localhost",
            ValidateAudience = true,
            ValidAudience = "Audience",
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = _securityKey,
            RequireExpirationTime = true,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero
        };

        var principal = handler.ValidateToken(result.AccessToken, validationParameters, out var validatedToken);
        Assert.IsNotNull(principal);
        Assert.IsInstanceOfType<JwtSecurityToken>(validatedToken);
    }

    [TestMethod]
    public async Task AtualizarPermissaoTest()
    {
        await _identityService.CasdastraUsuarios();

        var permissao = new UsuarioAtualizarPermissaoRequest
        {
            Email = "Teste@teste.com",
            Roles = Roles.Administrador
        };

        var result = await _identityService.AtualizarPermissao(permissao);

        Assert.IsNotNull(result);
        Assert.IsTrue(result.Sucesso, string.Join("; ", result.Erros));

        var userManager = _serviceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var user = await userManager.FindByEmailAsync("teste@teste.com");
        Assert.IsNotNull(user);

        var roles = await userManager.GetRolesAsync(user);
        CollectionAssert.Contains(roles.ToList(), nameof(Roles.Administrador));
        CollectionAssert.DoesNotContain(roles.ToList(), "Roles");
    }

    [TestMethod]
    public async Task AtualizarSenhaTest()
    {
        await _identityService.CasdastraUsuarios();

        var senha = new UsuarioAtualizarSenhaRequest
        {
            Email = "Teste@teste.com",
            SenhaAtual = "Ci102030a@",
            NovaSenha = "Teste1234#",
            SenhaConfirmacao = "Teste1234#"
        };

        var result = await _identityService.AtualizarSenha(senha);

        Assert.IsNotNull(result);
        Assert.IsTrue(result.Sucesso, string.Join("; ", result.Erros));
    }

    [TestMethod]
    public async Task AtualizarSenhaInternoTest()
    {
        await _identityService.CasdastraUsuarios();

        var senha = new UsuarioCadastroRequest
        {
            Email = "Teste@teste.com",
            Senha = "NovaSenha123@",
            SenhaConfirmacao = "NovaSenha123@"
        };

        var result = await _identityService.AtualizarSenhaInterno(senha);

        Assert.IsNotNull(result);
        Assert.IsTrue(result.Sucesso, string.Join("; ", result.Erros));
    }

    [TestMethod]
    public async Task ObterTodosUsuariosTest()
    {
        await _identityService.CasdastraUsuarios();

        var result = await _identityService.ObterTodosUsuarios();

        Assert.IsNotNull(result);
        Assert.IsTrue(result.Sucesso);
        Assert.AreEqual(2, result.Usuarios.Count);
    }
}
