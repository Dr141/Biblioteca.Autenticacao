namespace Identity.Domain.ValueObjects;

/// <summary>
/// Value Object que representa um par de tokens de autenticação (Access Token e Refresh Token) e suas expirações em UTC.
/// </summary>
public sealed class TokenPair : IEquatable<TokenPair>
{
    /// <summary>
    /// Token JWT de acesso.
    /// </summary>
    public string AccessToken { get; }

    /// <summary>
    /// Token de atualização (Refresh Token).
    /// </summary>
    public string RefreshToken { get; }

    /// <summary>
    /// Data e hora de expiração do Access Token em UTC.
    /// </summary>
    public DateTime AccessTokenExpiresAtUtc { get; }

    /// <summary>
    /// Data e hora de expiração do Refresh Token em UTC.
    /// </summary>
    public DateTime RefreshTokenExpiresAtUtc { get; }

    /// <summary>
    /// Inicializa uma nova instância de <see cref="TokenPair"/>.
    /// </summary>
    /// <param name="accessToken">Token de acesso.</param>
    /// <param name="refreshToken">Token de atualização.</param>
    /// <param name="accessTokenExpiresAtUtc">Data de expiração do token de acesso em UTC.</param>
    /// <param name="refreshTokenExpiresAtUtc">Data de expiração do token de atualização em UTC.</param>
    /// <exception cref="ArgumentException">Lançada quando os tokens são nulos ou vazios.</exception>
    public TokenPair(
        string accessToken,
        string refreshToken,
        DateTime accessTokenExpiresAtUtc,
        DateTime refreshTokenExpiresAtUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(accessToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(refreshToken);

        AccessToken = accessToken;
        RefreshToken = refreshToken;
        AccessTokenExpiresAtUtc = accessTokenExpiresAtUtc;
        RefreshTokenExpiresAtUtc = refreshTokenExpiresAtUtc;
    }

    /// <inheritdoc />
    public bool Equals(TokenPair? other)
    {
        if (other is null)
        {
            return false;
        }

        return string.Equals(AccessToken, other.AccessToken, StringComparison.Ordinal)
            && string.Equals(RefreshToken, other.RefreshToken, StringComparison.Ordinal)
            && AccessTokenExpiresAtUtc.Equals(other.AccessTokenExpiresAtUtc)
            && RefreshTokenExpiresAtUtc.Equals(other.RefreshTokenExpiresAtUtc);
    }

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is TokenPair other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() =>
        HashCode.Combine(AccessToken, RefreshToken, AccessTokenExpiresAtUtc, RefreshTokenExpiresAtUtc);

    /// <summary>
    /// Compara dois objetos <see cref="TokenPair"/> por igualdade de valor.
    /// </summary>
    public static bool operator ==(TokenPair? left, TokenPair? right) => Equals(left, right);

    /// <summary>
    /// Compara dois objetos <see cref="TokenPair"/> por desigualdade de valor.
    /// </summary>
    public static bool operator !=(TokenPair? left, TokenPair? right) => !Equals(left, right);
}
