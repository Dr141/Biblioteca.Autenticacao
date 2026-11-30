using Identity.Domain.Entities;
using Identity.Domain.Interfaces;
using Identity.Domain.ValueObjects;
using Identity.Infraestrutura.Configurations;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace Identity.Infraestrutura.Services;

/// <summary>
/// Implementação de <see cref="ITokenGenerator"/> responsável pela emissão de tokens JWT e Refresh Tokens.
/// </summary>
public sealed class JwtTokenGenerator : ITokenGenerator
{
    private readonly JwtOptions _jwtOptions;
    private readonly UserManager<IdentityUser> _userManager;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Inicializa uma nova instância de <see cref="JwtTokenGenerator"/>.
    /// </summary>
    /// <param name="jwtOptions">Configurações de emissão de JWT.</param>
    /// <param name="userManager">Gerenciador de usuários do ASP.NET Core Identity.</param>
    /// <param name="timeProvider">Provedor de data e hora utilizado em UTC.</param>
    public JwtTokenGenerator(
        IOptions<JwtOptions> jwtOptions,
        UserManager<IdentityUser> userManager,
        TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(jwtOptions);
        ArgumentNullException.ThrowIfNull(userManager);
        ArgumentNullException.ThrowIfNull(timeProvider);

        _jwtOptions = jwtOptions.Value;
        _userManager = userManager;
        _timeProvider = timeProvider;
    }

    /// <inheritdoc />
    public async Task<TokenPair> GerarTokensAsync(Usuario usuario, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(usuario);
        cancellationToken.ThrowIfCancellationRequested();

        if (_jwtOptions.SigningCredentials is null)
        {
            throw new InvalidOperationException("SigningCredentials não configuradas em JwtOptions.");
        }

        var nowUtc = _timeProvider.GetUtcNow().UtcDateTime;
        var accessTokenExpiresAtUtc = nowUtc.AddSeconds(_jwtOptions.AccessTokenExpiration);
        var refreshTokenExpiresAtUtc = nowUtc.AddSeconds(_jwtOptions.RefreshTokenExpiration);

        var accessTokenClaims = await ObterClaimsAsync(usuario, nowUtc, adicionarClaimsUsuario: true);
        var refreshTokenClaims = await ObterClaimsAsync(usuario, nowUtc, adicionarClaimsUsuario: false);

        var accessToken = GerarToken(accessTokenClaims, nowUtc, accessTokenExpiresAtUtc);
        var refreshToken = GerarToken(refreshTokenClaims, nowUtc, refreshTokenExpiresAtUtc);

        return new TokenPair(accessToken, refreshToken, accessTokenExpiresAtUtc, refreshTokenExpiresAtUtc);
    }

    private string GerarToken(IEnumerable<Claim> claims, DateTime notBeforeUtc, DateTime expiresUtc)
    {
        var jwt = new JwtSecurityToken(
            issuer: _jwtOptions.Issuer,
            audience: _jwtOptions.Audience,
            claims: claims,
            notBefore: notBeforeUtc,
            expires: expiresUtc,
            signingCredentials: _jwtOptions.SigningCredentials);

        return new JwtSecurityTokenHandler().WriteToken(jwt);
    }

    private async Task<IList<Claim>> ObterClaimsAsync(Usuario usuario, DateTime nowUtc, bool adicionarClaimsUsuario)
    {
        var epochNow = EpochTime.GetIntDate(nowUtc).ToString(CultureInfo.InvariantCulture);

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, usuario.Id.ToString()),
            new(JwtRegisteredClaimNames.Email, usuario.Email.Endereco),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new(JwtRegisteredClaimNames.Nbf, epochNow, ClaimValueTypes.Integer64),
            new(JwtRegisteredClaimNames.Iat, epochNow, ClaimValueTypes.Integer64)
        };

        if (adicionarClaimsUsuario)
        {
            var identityUser = await _userManager.FindByIdAsync(usuario.Id.ToString());
            if (identityUser is not null)
            {
                var userClaims = await _userManager.GetClaimsAsync(identityUser);
                claims.AddRange(userClaims);

                var identityRoles = await _userManager.GetRolesAsync(identityUser);
                foreach (var role in identityRoles)
                {
                    claims.Add(new Claim("role", role));
                }
            }
            else
            {
                foreach (var role in usuario.Roles)
                {
                    claims.Add(new Claim("role", role.ToString()));
                }
            }
        }

        return claims;
    }
}
