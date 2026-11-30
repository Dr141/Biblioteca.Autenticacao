using Microsoft.IdentityModel.Tokens;

namespace Identity.Infraestrutura.Configurations;

/// <summary>
/// Classe base das configurações do Jwt.
/// </summary>
public class JwtOptions
{
    /// <summary>
    /// Emissor do token JWT.
    /// </summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>
    /// Público-alvo (audience) do token JWT.
    /// </summary>
    public string Audience { get; set; } = string.Empty;

    /// <summary>
    /// Credenciais de assinatura utilizadas para gerar e validar tokens JWT.
    /// </summary>
    public SigningCredentials? SigningCredentials { get; set; }

    /// <summary>
    /// Tempo de expiração do Access Token em segundos.
    /// </summary>
    public int AccessTokenExpiration { get; set; } = 3600;

    /// <summary>
    /// Tempo de expiração do Refresh Token em segundos.
    /// </summary>
    public int RefreshTokenExpiration { get; set; } = 10800;
}
