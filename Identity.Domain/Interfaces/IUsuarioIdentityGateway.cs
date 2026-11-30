using Identity.Domain.Common;
using Identity.Domain.Entities;
using Identity.Domain.Enums;
using Identity.Domain.ValueObjects;

namespace Identity.Domain.Interfaces;

/// <summary>
/// Porta de saída para operações de persistência e autenticação de usuários no provedor de identidade.
/// </summary>
public interface IUsuarioIdentityGateway
{
    /// <summary>
    /// Obtém um usuário pelo seu identificador único.
    /// </summary>
    Task<Usuario?> ObterPorIdAsync(Guid id, CancellationToken cancellationToken = default);

    /// <summary>
    /// Obtém um usuário pelo seu endereço de e-mail.
    /// </summary>
    Task<Usuario?> ObterPorEmailAsync(Email email, CancellationToken cancellationToken = default);

    /// <summary>
    /// Obtém todos os usuários cadastrados.
    /// </summary>
    Task<IReadOnlyCollection<Usuario>> ObterTodosAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Cria um novo usuário com e-mail e senha informados.
    /// </summary>
    Task<DomainResult<Usuario>> CriarAsync(Email email, string senha, CancellationToken cancellationToken = default);

    /// <summary>
    /// Valida as credenciais de acesso de um usuário.
    /// </summary>
    Task<DomainResult<Usuario>> ValidarCredenciaisAsync(Email email, string senha, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atribui um perfil ao usuário informado.
    /// </summary>
    Task<DomainResult> AtribuirRoleAsync(Guid usuarioId, RoleUsuario role, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atualiza a senha de um usuário mediante validação da senha atual.
    /// </summary>
    Task<DomainResult> AtualizarSenhaAsync(Guid usuarioId, string senhaAtual, string novaSenha, CancellationToken cancellationToken = default);

    /// <summary>
    /// Redefine a senha de um usuário sem exigir a senha atual.
    /// </summary>
    Task<DomainResult> RedefinirSenhaAsync(Guid usuarioId, string novaSenha, CancellationToken cancellationToken = default);
}
