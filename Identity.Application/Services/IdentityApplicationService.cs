using Identity.Application.DTOs.Request;
using Identity.Application.DTOs.Response;
using Identity.Application.Enums;
using Identity.Application.Interfaces.ServicesIdentity;
using Identity.Domain.Enums;
using Identity.Domain.Interfaces;
using Identity.Domain.ValueObjects;

namespace Identity.Application.Services;

/// <summary>
/// Serviço de aplicação responsável por orquestrar os casos de uso de identidade e autenticação.
/// </summary>
public sealed class IdentityApplicationService : IIdentityService
{
    private readonly IUsuarioIdentityGateway _usuarioGateway;
    private readonly ITokenGenerator _tokenGenerator;

    /// <summary>
    /// Inicializa uma nova instância de <see cref="IdentityApplicationService"/>.
    /// </summary>
    /// <param name="usuarioGateway">Gateway de persistência e autenticação de usuários.</param>
    /// <param name="tokenGenerator">Gerador de pares de tokens JWT e Refresh Token.</param>
    public IdentityApplicationService(
        IUsuarioIdentityGateway usuarioGateway,
        ITokenGenerator tokenGenerator)
    {
        ArgumentNullException.ThrowIfNull(usuarioGateway);
        ArgumentNullException.ThrowIfNull(tokenGenerator);

        _usuarioGateway = usuarioGateway;
        _tokenGenerator = tokenGenerator;
    }

    /// <inheritdoc />
    public async Task<UsuarioCadastroResponse> CadastrarUsuario(UsuarioCadastroRequest usuarioCadastro)
    {
        ArgumentNullException.ThrowIfNull(usuarioCadastro);

        var emailResult = Email.Criar(usuarioCadastro.Email);
        if (!emailResult.Sucesso)
        {
            return CriarCadastroFalha(emailResult.Erros);
        }

        var erroSenha = ValidarNovaSenha(usuarioCadastro.Senha, usuarioCadastro.SenhaConfirmacao, "A senha é obrigatória.");
        if (erroSenha is not null)
        {
            return CriarCadastroFalha([erroSenha]);
        }

        var resultado = await _usuarioGateway.CriarAsync(emailResult.Valor!, usuarioCadastro.Senha);
        return resultado.Sucesso
            ? new UsuarioCadastroResponse(true)
            : CriarCadastroFalha(resultado.Erros);
    }

    /// <inheritdoc />
    public async Task<UsuarioLoginResponse> Login(UsuarioLoginRequest usuarioLogin)
    {
        ArgumentNullException.ThrowIfNull(usuarioLogin);

        var emailResult = Email.Criar(usuarioLogin.Email);
        if (!emailResult.Sucesso)
        {
            return CriarLoginFalha(emailResult.Erros);
        }

        if (string.IsNullOrWhiteSpace(usuarioLogin.Senha))
        {
            return CriarLoginFalha(["A senha é obrigatória."]);
        }

        var resultado = await _usuarioGateway.ValidarCredenciaisAsync(emailResult.Valor!, usuarioLogin.Senha);
        if (!resultado.Sucesso || resultado.Valor is null)
        {
            var erros = resultado.Erros.Count > 0
                ? resultado.Erros
                : ["Usuário ou senha estão incorretos."];
            return CriarLoginFalha(erros);
        }

        if (resultado.Valor.Bloqueado)
        {
            return CriarLoginFalha(["Essa conta está bloqueada."]);
        }

        var tokenPair = await _tokenGenerator.GerarTokensAsync(resultado.Valor);
        return new UsuarioLoginResponse(true, tokenPair.AccessToken, tokenPair.RefreshToken);
    }

    /// <inheritdoc />
    public async Task<UsuarioCadastroResponse> AtualizarPermissao(UsuarioAtualizarPermissaoRequest usuarioPermissao)
    {
        ArgumentNullException.ThrowIfNull(usuarioPermissao);

        var emailResult = Email.Criar(usuarioPermissao.Email);
        if (!emailResult.Sucesso)
        {
            return CriarCadastroFalha(emailResult.Erros);
        }

        if (!Enum.IsDefined(usuarioPermissao.Roles))
        {
            return CriarCadastroFalha(["Perfil de acesso inválido."]);
        }

        var usuario = await _usuarioGateway.ObterPorEmailAsync(emailResult.Valor!);
        if (usuario is null)
        {
            return CriarCadastroFalha(["Usuário não encontrado."]);
        }

        var role = MapearRole(usuarioPermissao.Roles);
        var resultado = await _usuarioGateway.AtribuirRoleAsync(usuario.Id, role);

        return resultado.Sucesso
            ? new UsuarioCadastroResponse(true)
            : CriarCadastroFalha(resultado.Erros);
    }

    /// <inheritdoc />
    public async Task<UsuarioCadastroResponse> AtualizarSenha(UsuarioAtualizarSenhaRequest usuarioLoginAtualizarSenha)
    {
        ArgumentNullException.ThrowIfNull(usuarioLoginAtualizarSenha);

        var emailResult = Email.Criar(usuarioLoginAtualizarSenha.Email);
        if (!emailResult.Sucesso)
        {
            return CriarCadastroFalha(emailResult.Erros);
        }

        if (string.IsNullOrWhiteSpace(usuarioLoginAtualizarSenha.SenhaAtual))
        {
            return CriarCadastroFalha(["A senha atual é obrigatória."]);
        }

        var erroNovaSenha = ValidarNovaSenha(
            usuarioLoginAtualizarSenha.NovaSenha,
            usuarioLoginAtualizarSenha.SenhaConfirmacao,
            "A nova senha é obrigatória.");
        if (erroNovaSenha is not null)
        {
            return CriarCadastroFalha([erroNovaSenha]);
        }

        var usuario = await _usuarioGateway.ObterPorEmailAsync(emailResult.Valor!);
        if (usuario is null)
        {
            return CriarCadastroFalha(["Usuário não encontrado."]);
        }

        var resultado = await _usuarioGateway.AtualizarSenhaAsync(
            usuario.Id,
            usuarioLoginAtualizarSenha.SenhaAtual,
            usuarioLoginAtualizarSenha.NovaSenha);

        return resultado.Sucesso
            ? new UsuarioCadastroResponse(true)
            : CriarCadastroFalha(resultado.Erros);
    }

    /// <inheritdoc />
    public async Task<UsuarioCadastroResponse> AtualizarSenhaInterno(UsuarioCadastroRequest usuarioLoginAtualizarSenha)
    {
        ArgumentNullException.ThrowIfNull(usuarioLoginAtualizarSenha);

        var emailResult = Email.Criar(usuarioLoginAtualizarSenha.Email);
        if (!emailResult.Sucesso)
        {
            return CriarCadastroFalha(emailResult.Erros);
        }

        var erroSenha = ValidarNovaSenha(
            usuarioLoginAtualizarSenha.Senha,
            usuarioLoginAtualizarSenha.SenhaConfirmacao,
            "A senha é obrigatória.");
        if (erroSenha is not null)
        {
            return CriarCadastroFalha([erroSenha]);
        }

        var usuario = await _usuarioGateway.ObterPorEmailAsync(emailResult.Valor!);
        if (usuario is null)
        {
            return CriarCadastroFalha(["Usuário não encontrado."]);
        }

        var resultado = await _usuarioGateway.RedefinirSenhaAsync(usuario.Id, usuarioLoginAtualizarSenha.Senha);

        return resultado.Sucesso
            ? new UsuarioCadastroResponse(true)
            : CriarCadastroFalha(resultado.Erros);
    }

    /// <inheritdoc />
    public async Task<UsuariosResponse> ObterTodosUsuarios()
    {
        var usuarios = await _usuarioGateway.ObterTodosAsync();
        var response = new UsuariosResponse();

        foreach (var usuario in usuarios)
        {
            response.AdicionarUsuario(usuario.Email.Endereco, usuario.EmailConfirmado);
        }

        return response;
    }

    private static RoleUsuario MapearRole(Roles role) => role switch
    {
        Roles.Administrador => RoleUsuario.Administrador,
        Roles.Consulta => RoleUsuario.Consulta,
        Roles.Comum => RoleUsuario.Comum,
        _ => throw new ArgumentOutOfRangeException(nameof(role), role, "Perfil de acesso inválido.")
    };

    private static string? ValidarNovaSenha(string senha, string confirmacao, string mensagemObrigatoria)
    {
        if (string.IsNullOrWhiteSpace(senha))
        {
            return mensagemObrigatoria;
        }

        if (!string.Equals(senha, confirmacao, StringComparison.Ordinal))
        {
            return "As senhas devem ser iguais.";
        }

        return null;
    }

    private static UsuarioCadastroResponse CriarCadastroFalha(IEnumerable<string> erros)
    {
        var response = new UsuarioCadastroResponse(false);
        response.AdicionarErros(erros);
        return response;
    }

    private static UsuarioLoginResponse CriarLoginFalha(IEnumerable<string> erros)
    {
        var response = new UsuarioLoginResponse();
        response.AdicionarErros(erros);
        return response;
    }
}
