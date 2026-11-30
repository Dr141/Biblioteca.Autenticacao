using Identity.Application.DTOs.Request;
using Identity.Application.DTOs.Response;

namespace Identity.Application.Interfaces.ServicesIdentity;

/// <summary>
/// Interface para padronizar a autenticação com identity.
/// </summary>
public interface IIdentityService
{
    /// <summary>
    /// Cadastra um novo usuário no sistema.
    /// </summary>
    /// <param name="usuarioCadastro">Dados de cadastro do usuário.</param>
    /// <returns>Resultado da operação de cadastro.</returns>
    Task<UsuarioCadastroResponse> CadastrarUsuario(UsuarioCadastroRequest usuarioCadastro);

    /// <summary>
    /// Realiza a autenticação do usuário e gera os tokens de acesso.
    /// </summary>
    /// <param name="usuarioLogin">Credenciais de login do usuário.</param>
    /// <returns>Resultado da autenticação contendo tokens ou erros.</returns>
    Task<UsuarioLoginResponse> Login(UsuarioLoginRequest usuarioLogin);

    /// <summary>
    /// Atualiza o perfil de permissão (role) de um usuário.
    /// </summary>
    /// <param name="usuarioPermissao">Dados do usuário e novo perfil de acesso.</param>
    /// <returns>Resultado da atualização de permissão.</returns>
    Task<UsuarioCadastroResponse> AtualizarPermissao(UsuarioAtualizarPermissaoRequest usuarioPermissao);

    /// <summary>
    /// Atualiza a senha de um usuário validando a senha atual.
    /// </summary>
    /// <param name="usuarioLoginAtualizarSenha">Dados contendo e-mail, senha atual e nova senha.</param>
    /// <returns>Resultado da atualização de senha.</returns>
    Task<UsuarioCadastroResponse> AtualizarSenha(UsuarioAtualizarSenhaRequest usuarioLoginAtualizarSenha);

    /// <summary>
    /// Atualiza a senha de um usuário de forma interna, sem validação da senha atual.
    /// </summary>
    /// <param name="usuarioLoginAtualizarSenha">Dados contendo e-mail e nova senha.</param>
    /// <returns>Resultado da atualização de senha.</returns>
    Task<UsuarioCadastroResponse> AtualizarSenhaInterno(UsuarioCadastroRequest usuarioLoginAtualizarSenha);

    /// <summary>
    /// Obtém todos os usuários cadastrados no sistema.
    /// </summary>
    /// <returns>Resposta contendo o dicionário de usuários e status de confirmação de e-mail.</returns>
    Task<UsuariosResponse> ObterTodosUsuarios();
}
