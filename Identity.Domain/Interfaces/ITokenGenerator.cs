using Identity.Domain.Entities;
using Identity.Domain.ValueObjects;

namespace Identity.Domain.Interfaces;

/// <summary>
/// Porta de saída responsável pela geração de pares de tokens de autenticação para um usuário.
/// </summary>
public interface ITokenGenerator
{
    /// <summary>
    /// Gera um novo par de tokens (Access Token e Refresh Token) para o usuário informado.
    /// </summary>
    /// <param name="usuario">Usuário autenticado.</param>
    /// <param name="cancellationToken">Token de cancelamento da operação.</param>
    /// <returns>Par de tokens gerado para o usuário.</returns>
    Task<TokenPair> GerarTokensAsync(Usuario usuario, CancellationToken cancellationToken = default);
}
