using Identity.Application.DTOs.Request;
using Identity.Application.DTOs.Response;
using Identity.Application.Interfaces.ServicesIdentity;
using Identity.Application.Services;
using Identity.Domain.Interfaces;

namespace Identity.Infraestrutura.Services;

/// <summary>
/// Fachada de infraestrutura que delega as operações de identidade para <see cref="IdentityApplicationService"/>.
/// </summary>
public class IdentityService : IIdentityService
{
    private readonly IdentityApplicationService _applicationService;

    /// <summary>
    /// Inicializa uma nova instância de <see cref="IdentityService"/>.
    /// </summary>
    /// <param name="usuarioGateway">Gateway de persistência e autenticação de usuários.</param>
    /// <param name="tokenGenerator">Gerador de tokens JWT e Refresh Token.</param>
    public IdentityService(IUsuarioIdentityGateway usuarioGateway, ITokenGenerator tokenGenerator)
    {
        _applicationService = new IdentityApplicationService(usuarioGateway, tokenGenerator);
    }

    /// <inheritdoc />
    public Task<UsuarioCadastroResponse> CadastrarUsuario(UsuarioCadastroRequest usuarioCadastro) =>
        _applicationService.CadastrarUsuario(usuarioCadastro);

    /// <inheritdoc />
    public Task<UsuarioLoginResponse> Login(UsuarioLoginRequest usuarioLogin) =>
        _applicationService.Login(usuarioLogin);

    /// <inheritdoc />
    public Task<UsuarioCadastroResponse> AtualizarPermissao(UsuarioAtualizarPermissaoRequest usuarioPermissao) =>
        _applicationService.AtualizarPermissao(usuarioPermissao);

    /// <inheritdoc />
    public Task<UsuarioCadastroResponse> AtualizarSenha(UsuarioAtualizarSenhaRequest usuarioLoginAtualizarSenha) =>
        _applicationService.AtualizarSenha(usuarioLoginAtualizarSenha);

    /// <inheritdoc />
    public Task<UsuarioCadastroResponse> AtualizarSenhaInterno(UsuarioCadastroRequest usuarioLoginAtualizarSenha) =>
        _applicationService.AtualizarSenhaInterno(usuarioLoginAtualizarSenha);

    /// <inheritdoc />
    public Task<UsuariosResponse> ObterTodosUsuarios() =>
        _applicationService.ObterTodosUsuarios();
}
