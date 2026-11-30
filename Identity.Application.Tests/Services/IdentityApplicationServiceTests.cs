using Identity.Application.DTOs.Request;
using Identity.Application.Enums;
using Identity.Application.Services;
using Identity.Domain.Common;
using Identity.Domain.Entities;
using Identity.Domain.Enums;
using Identity.Domain.Interfaces;
using Identity.Domain.ValueObjects;
using Moq;

namespace Identity.Application.Tests.Services;

[TestClass]
public class IdentityApplicationServiceTests
{
    private Mock<IUsuarioIdentityGateway> _gatewayMock = null!;
    private Mock<ITokenGenerator> _tokenGeneratorMock = null!;
    private IdentityApplicationService _service = null!;

    [TestInitialize]
    public void Setup()
    {
        _gatewayMock = new Mock<IUsuarioIdentityGateway>(MockBehavior.Strict);
        _tokenGeneratorMock = new Mock<ITokenGenerator>(MockBehavior.Strict);
        _service = new IdentityApplicationService(_gatewayMock.Object, _tokenGeneratorMock.Object);
    }

    #region CadastrarUsuario

    [TestMethod]
    public async Task CadastrarUsuario_ComDadosValidos_DeveRetornarSucesso()
    {
        var request = new UsuarioCadastroRequest
        {
            Email = "Usuario@Teste.com",
            Senha = "Password@123",
            SenhaConfirmacao = "Password@123"
        };
        var emailEsperado = new Email("usuario@teste.com");
        var usuarioCriado = new Usuario(Guid.NewGuid(), emailEsperado);

        _gatewayMock
            .Setup(g => g.CriarAsync(emailEsperado, request.Senha, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult<Usuario>.Ok(usuarioCriado));

        var response = await _service.CadastrarUsuario(request);

        Assert.IsTrue(response.Sucesso);
        Assert.AreEqual(0, response.Erros.Count);
        _gatewayMock.VerifyAll();
    }

    [TestMethod]
    public async Task CadastrarUsuario_ComEmailInvalido_DeveRetornarFalhaSemChamarGateway()
    {
        var request = new UsuarioCadastroRequest
        {
            Email = "email-invalido",
            Senha = "Password@123",
            SenhaConfirmacao = "Password@123"
        };

        var response = await _service.CadastrarUsuario(request);

        Assert.IsFalse(response.Sucesso);
        Assert.IsTrue(response.Erros.Count > 0);
        _gatewayMock.VerifyNoOtherCalls();
    }

    [TestMethod]
    public async Task CadastrarUsuario_ComSenhasDiferentes_DeveRetornarFalhaSemChamarGateway()
    {
        var request = new UsuarioCadastroRequest
        {
            Email = "usuario@teste.com",
            Senha = "Password@123",
            SenhaConfirmacao = "OutraSenha@123"
        };

        var response = await _service.CadastrarUsuario(request);

        Assert.IsFalse(response.Sucesso);
        CollectionAssert.Contains(response.Erros, "As senhas devem ser iguais.");
        _gatewayMock.VerifyNoOtherCalls();
    }

    [TestMethod]
    public async Task CadastrarUsuario_QuandoGatewayFalha_DeveRetornarErrosDoGateway()
    {
        var request = new UsuarioCadastroRequest
        {
            Email = "usuario@teste.com",
            Senha = "Password@123",
            SenhaConfirmacao = "Password@123"
        };
        var emailEsperado = new Email("usuario@teste.com");

        _gatewayMock
            .Setup(g => g.CriarAsync(emailEsperado, request.Senha, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult<Usuario>.Falha("E-mail já cadastrado."));

        var response = await _service.CadastrarUsuario(request);

        Assert.IsFalse(response.Sucesso);
        CollectionAssert.Contains(response.Erros, "E-mail já cadastrado.");
        _gatewayMock.VerifyAll();
    }

    #endregion

    #region Login

    [TestMethod]
    public async Task Login_ComCredenciaisValidas_DeveRetornarTokensESucesso()
    {
        var request = new UsuarioLoginRequest
        {
            Email = "usuario@teste.com",
            Senha = "Password@123"
        };
        var emailEsperado = new Email("usuario@teste.com");
        var usuario = new Usuario(Guid.NewGuid(), emailEsperado, emailConfirmado: true);
        var tokenPair = new TokenPair(
            "access-token-jwt",
            "refresh-token-jwt",
            DateTime.UtcNow.AddMinutes(15),
            DateTime.UtcNow.AddDays(7));

        _gatewayMock
            .Setup(g => g.ValidarCredenciaisAsync(emailEsperado, request.Senha, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult<Usuario>.Ok(usuario));

        _tokenGeneratorMock
            .Setup(t => t.GerarTokensAsync(usuario, It.IsAny<CancellationToken>()))
            .ReturnsAsync(tokenPair);

        var response = await _service.Login(request);

        Assert.IsTrue(response.Sucesso);
        Assert.AreEqual("access-token-jwt", response.AccessToken);
        Assert.AreEqual("refresh-token-jwt", response.RefreshToken);
        Assert.AreEqual(0, response.Erros.Count);
        _gatewayMock.VerifyAll();
        _tokenGeneratorMock.VerifyAll();
    }

    [TestMethod]
    public async Task Login_ComEmailInvalido_DeveRetornarFalhaSemChamarGateway()
    {
        var request = new UsuarioLoginRequest
        {
            Email = "",
            Senha = "Password@123"
        };

        var response = await _service.Login(request);

        Assert.IsFalse(response.Sucesso);
        Assert.IsNull(response.AccessToken);
        Assert.IsNull(response.RefreshToken);
        Assert.IsTrue(response.Erros.Count > 0);
        _gatewayMock.VerifyNoOtherCalls();
        _tokenGeneratorMock.VerifyNoOtherCalls();
    }

    [TestMethod]
    public async Task Login_ComCredenciaisInvalidas_DeveRetornarFalhaSemGerarTokens()
    {
        var request = new UsuarioLoginRequest
        {
            Email = "usuario@teste.com",
            Senha = "SenhaErrada"
        };
        var emailEsperado = new Email("usuario@teste.com");

        _gatewayMock
            .Setup(g => g.ValidarCredenciaisAsync(emailEsperado, request.Senha, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult<Usuario>.Falha("Usuário ou senha estão incorretos."));

        var response = await _service.Login(request);

        Assert.IsFalse(response.Sucesso);
        Assert.IsNull(response.AccessToken);
        Assert.IsNull(response.RefreshToken);
        CollectionAssert.Contains(response.Erros, "Usuário ou senha estão incorretos.");
        _gatewayMock.VerifyAll();
        _tokenGeneratorMock.VerifyNoOtherCalls();
    }

    [TestMethod]
    public async Task Login_ComUsuarioBloqueado_DeveRetornarFalhaSemGerarTokens()
    {
        var request = new UsuarioLoginRequest
        {
            Email = "usuario@teste.com",
            Senha = "Password@123"
        };
        var emailEsperado = new Email("usuario@teste.com");
        var usuarioBloqueado = new Usuario(Guid.NewGuid(), emailEsperado, emailConfirmado: true, bloqueado: true);

        _gatewayMock
            .Setup(g => g.ValidarCredenciaisAsync(emailEsperado, request.Senha, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult<Usuario>.Ok(usuarioBloqueado));

        var response = await _service.Login(request);

        Assert.IsFalse(response.Sucesso);
        Assert.IsNull(response.AccessToken);
        Assert.IsNull(response.RefreshToken);
        CollectionAssert.Contains(response.Erros, "Essa conta está bloqueada.");
        _gatewayMock.VerifyAll();
        _tokenGeneratorMock.VerifyNoOtherCalls();
    }

    #endregion

    #region AtualizarPermissao

    [TestMethod]
    [DataRow(Roles.Administrador, RoleUsuario.Administrador)]
    [DataRow(Roles.Consulta, RoleUsuario.Consulta)]
    [DataRow(Roles.Comum, RoleUsuario.Comum)]
    public async Task AtualizarPermissao_ComDadosValidos_DeveMapearRoleEAtualizarNoGateway(
        Roles roleAplicacao,
        RoleUsuario roleDominioEsperada)
    {
        var request = new UsuarioAtualizarPermissaoRequest
        {
            Email = "usuario@teste.com",
            Roles = roleAplicacao
        };
        var emailEsperado = new Email("usuario@teste.com");
        var usuario = new Usuario(Guid.NewGuid(), emailEsperado);

        _gatewayMock
            .Setup(g => g.ObterPorEmailAsync(emailEsperado, It.IsAny<CancellationToken>()))
            .ReturnsAsync(usuario);

        _gatewayMock
            .Setup(g => g.AtribuirRoleAsync(usuario.Id, roleDominioEsperada, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult.Ok());

        var response = await _service.AtualizarPermissao(request);

        Assert.IsTrue(response.Sucesso);
        Assert.AreEqual(0, response.Erros.Count);
        _gatewayMock.VerifyAll();
    }

    [TestMethod]
    public async Task AtualizarPermissao_QuandoUsuarioNaoEncontrado_DeveRetornarFalha()
    {
        var request = new UsuarioAtualizarPermissaoRequest
        {
            Email = "inexistente@teste.com",
            Roles = Roles.Administrador
        };
        var emailEsperado = new Email("inexistente@teste.com");

        _gatewayMock
            .Setup(g => g.ObterPorEmailAsync(emailEsperado, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Usuario?)null);

        var response = await _service.AtualizarPermissao(request);

        Assert.IsFalse(response.Sucesso);
        CollectionAssert.Contains(response.Erros, "Usuário não encontrado.");
        _gatewayMock.VerifyAll();
    }

    [TestMethod]
    public async Task AtualizarPermissao_QuandoGatewayFalha_DeveRetornarErros()
    {
        var request = new UsuarioAtualizarPermissaoRequest
        {
            Email = "usuario@teste.com",
            Roles = Roles.Consulta
        };
        var emailEsperado = new Email("usuario@teste.com");
        var usuario = new Usuario(Guid.NewGuid(), emailEsperado);

        _gatewayMock
            .Setup(g => g.ObterPorEmailAsync(emailEsperado, It.IsAny<CancellationToken>()))
            .ReturnsAsync(usuario);

        _gatewayMock
            .Setup(g => g.AtribuirRoleAsync(usuario.Id, RoleUsuario.Consulta, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult.Falha("Falha ao atribuir perfil."));

        var response = await _service.AtualizarPermissao(request);

        Assert.IsFalse(response.Sucesso);
        CollectionAssert.Contains(response.Erros, "Falha ao atribuir perfil.");
        _gatewayMock.VerifyAll();
    }

    #endregion

    #region AtualizarSenha

    [TestMethod]
    public async Task AtualizarSenha_ComDadosValidos_DeveRetornarSucesso()
    {
        var request = new UsuarioAtualizarSenhaRequest
        {
            Email = "usuario@teste.com",
            SenhaAtual = "SenhaAtual@123",
            NovaSenha = "NovaSenha@123",
            SenhaConfirmacao = "NovaSenha@123"
        };
        var emailEsperado = new Email("usuario@teste.com");
        var usuario = new Usuario(Guid.NewGuid(), emailEsperado);

        _gatewayMock
            .Setup(g => g.ObterPorEmailAsync(emailEsperado, It.IsAny<CancellationToken>()))
            .ReturnsAsync(usuario);

        _gatewayMock
            .Setup(g => g.AtualizarSenhaAsync(usuario.Id, request.SenhaAtual, request.NovaSenha, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult.Ok());

        var response = await _service.AtualizarSenha(request);

        Assert.IsTrue(response.Sucesso);
        Assert.AreEqual(0, response.Erros.Count);
        _gatewayMock.VerifyAll();
    }

    [TestMethod]
    public async Task AtualizarSenha_ComConfirmacaoDiferente_DeveRetornarFalhaSemChamarGateway()
    {
        var request = new UsuarioAtualizarSenhaRequest
        {
            Email = "usuario@teste.com",
            SenhaAtual = "SenhaAtual@123",
            NovaSenha = "NovaSenha@123",
            SenhaConfirmacao = "Diferente@123"
        };

        var response = await _service.AtualizarSenha(request);

        Assert.IsFalse(response.Sucesso);
        CollectionAssert.Contains(response.Erros, "As senhas devem ser iguais.");
        _gatewayMock.VerifyNoOtherCalls();
    }

    [TestMethod]
    public async Task AtualizarSenha_QuandoUsuarioNaoEncontrado_DeveRetornarFalha()
    {
        var request = new UsuarioAtualizarSenhaRequest
        {
            Email = "inexistente@teste.com",
            SenhaAtual = "SenhaAtual@123",
            NovaSenha = "NovaSenha@123",
            SenhaConfirmacao = "NovaSenha@123"
        };
        var emailEsperado = new Email("inexistente@teste.com");

        _gatewayMock
            .Setup(g => g.ObterPorEmailAsync(emailEsperado, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Usuario?)null);

        var response = await _service.AtualizarSenha(request);

        Assert.IsFalse(response.Sucesso);
        CollectionAssert.Contains(response.Erros, "Usuário não encontrado.");
        _gatewayMock.VerifyAll();
    }

    [TestMethod]
    public async Task AtualizarSenha_QuandoGatewayFalha_DeveRetornarErros()
    {
        var request = new UsuarioAtualizarSenhaRequest
        {
            Email = "usuario@teste.com",
            SenhaAtual = "SenhaErrada@123",
            NovaSenha = "NovaSenha@123",
            SenhaConfirmacao = "NovaSenha@123"
        };
        var emailEsperado = new Email("usuario@teste.com");
        var usuario = new Usuario(Guid.NewGuid(), emailEsperado);

        _gatewayMock
            .Setup(g => g.ObterPorEmailAsync(emailEsperado, It.IsAny<CancellationToken>()))
            .ReturnsAsync(usuario);

        _gatewayMock
            .Setup(g => g.AtualizarSenhaAsync(usuario.Id, request.SenhaAtual, request.NovaSenha, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult.Falha("Senha atual incorreta."));

        var response = await _service.AtualizarSenha(request);

        Assert.IsFalse(response.Sucesso);
        CollectionAssert.Contains(response.Erros, "Senha atual incorreta.");
        _gatewayMock.VerifyAll();
    }

    #endregion

    #region AtualizarSenhaInterno

    [TestMethod]
    public async Task AtualizarSenhaInterno_ComDadosValidos_DeveRedefinirSenhaERetornarSucesso()
    {
        var request = new UsuarioCadastroRequest
        {
            Email = "usuario@teste.com",
            Senha = "NovaSenha@123",
            SenhaConfirmacao = "NovaSenha@123"
        };
        var emailEsperado = new Email("usuario@teste.com");
        var usuario = new Usuario(Guid.NewGuid(), emailEsperado);

        _gatewayMock
            .Setup(g => g.ObterPorEmailAsync(emailEsperado, It.IsAny<CancellationToken>()))
            .ReturnsAsync(usuario);

        _gatewayMock
            .Setup(g => g.RedefinirSenhaAsync(usuario.Id, request.Senha, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult.Ok());

        var response = await _service.AtualizarSenhaInterno(request);

        Assert.IsTrue(response.Sucesso);
        Assert.AreEqual(0, response.Erros.Count);
        _gatewayMock.VerifyAll();
    }

    [TestMethod]
    public async Task AtualizarSenhaInterno_QuandoUsuarioNaoEncontrado_DeveRetornarFalha()
    {
        var request = new UsuarioCadastroRequest
        {
            Email = "inexistente@teste.com",
            Senha = "NovaSenha@123",
            SenhaConfirmacao = "NovaSenha@123"
        };
        var emailEsperado = new Email("inexistente@teste.com");

        _gatewayMock
            .Setup(g => g.ObterPorEmailAsync(emailEsperado, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Usuario?)null);

        var response = await _service.AtualizarSenhaInterno(request);

        Assert.IsFalse(response.Sucesso);
        CollectionAssert.Contains(response.Erros, "Usuário não encontrado.");
        _gatewayMock.VerifyAll();
    }

    [TestMethod]
    public async Task AtualizarSenhaInterno_QuandoGatewayFalha_DeveRetornarErros()
    {
        var request = new UsuarioCadastroRequest
        {
            Email = "usuario@teste.com",
            Senha = "NovaSenha@123",
            SenhaConfirmacao = "NovaSenha@123"
        };
        var emailEsperado = new Email("usuario@teste.com");
        var usuario = new Usuario(Guid.NewGuid(), emailEsperado);

        _gatewayMock
            .Setup(g => g.ObterPorEmailAsync(emailEsperado, It.IsAny<CancellationToken>()))
            .ReturnsAsync(usuario);

        _gatewayMock
            .Setup(g => g.RedefinirSenhaAsync(usuario.Id, request.Senha, It.IsAny<CancellationToken>()))
            .ReturnsAsync(DomainResult.Falha("Erro ao redefinir senha."));

        var response = await _service.AtualizarSenhaInterno(request);

        Assert.IsFalse(response.Sucesso);
        CollectionAssert.Contains(response.Erros, "Erro ao redefinir senha.");
        _gatewayMock.VerifyAll();
    }

    #endregion

    #region ObterTodosUsuarios

    [TestMethod]
    public async Task ObterTodosUsuarios_QuandoExistemUsuarios_DeveRetornarDicionarioPopulado()
    {
        var usuarios = new List<Usuario>
        {
            new(Guid.NewGuid(), new Email("admin@teste.com"), emailConfirmado: true),
            new(Guid.NewGuid(), new Email("comum@teste.com"), emailConfirmado: false)
        };

        _gatewayMock
            .Setup(g => g.ObterTodosAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(usuarios);

        var response = await _service.ObterTodosUsuarios();

        Assert.IsTrue(response.Sucesso);
        Assert.AreEqual(0, response.Erros.Count);
        Assert.AreEqual(2, response.Usuarios.Count);
        Assert.IsTrue(response.Usuarios["admin@teste.com"]);
        Assert.IsFalse(response.Usuarios["comum@teste.com"]);
        _gatewayMock.VerifyAll();
    }

    [TestMethod]
    public async Task ObterTodosUsuarios_QuandoListaVazia_DeveRetornarDicionarioVazioComSucesso()
    {
        _gatewayMock
            .Setup(g => g.ObterTodosAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<Usuario>());

        var response = await _service.ObterTodosUsuarios();

        Assert.IsTrue(response.Sucesso);
        Assert.AreEqual(0, response.Usuarios.Count);
        _gatewayMock.VerifyAll();
    }

    #endregion
}
