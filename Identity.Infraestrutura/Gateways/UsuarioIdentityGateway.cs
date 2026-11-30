using Identity.Domain.Common;
using Identity.Domain.Entities;
using Identity.Domain.Enums;
using Identity.Domain.Interfaces;
using Identity.Domain.ValueObjects;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infraestrutura.Gateways;

/// <summary>
/// Implementação de <see cref="IUsuarioIdentityGateway"/> baseada no ASP.NET Core Identity.
/// </summary>
public sealed class UsuarioIdentityGateway : IUsuarioIdentityGateway
{
    private readonly UserManager<IdentityUser> _userManager;
    private readonly SignInManager<IdentityUser> _signInManager;
    private readonly RoleManager<IdentityRole> _roleManager;

    /// <summary>
    /// Inicializa uma nova instância de <see cref="UsuarioIdentityGateway"/>.
    /// </summary>
    /// <param name="userManager">Gerenciador de usuários do ASP.NET Core Identity.</param>
    /// <param name="signInManager">Gerenciador de autenticação do ASP.NET Core Identity.</param>
    /// <param name="roleManager">Gerenciador de perfis do ASP.NET Core Identity.</param>
    public UsuarioIdentityGateway(
        UserManager<IdentityUser> userManager,
        SignInManager<IdentityUser> signInManager,
        RoleManager<IdentityRole> roleManager)
    {
        ArgumentNullException.ThrowIfNull(userManager);
        ArgumentNullException.ThrowIfNull(signInManager);
        ArgumentNullException.ThrowIfNull(roleManager);

        _userManager = userManager;
        _signInManager = signInManager;
        _roleManager = roleManager;
    }

    /// <inheritdoc />
    public async Task<Usuario?> ObterPorIdAsync(Guid id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var user = await _userManager.FindByIdAsync(id.ToString());
        return user is null ? null : await MapearParaDominioAsync(user);
    }

    /// <inheritdoc />
    public async Task<Usuario?> ObterPorEmailAsync(Email email, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(email);
        cancellationToken.ThrowIfCancellationRequested();

        var user = await _userManager.FindByEmailAsync(email.Endereco);
        return user is null ? null : await MapearParaDominioAsync(user);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyCollection<Usuario>> ObterTodosAsync(CancellationToken cancellationToken = default)
    {
        var users = await _userManager.Users
            .AsNoTracking()
            .ToListAsync(cancellationToken);

        var usuarios = new List<Usuario>(users.Count);
        foreach (var user in users)
        {
            var emailResult = Email.Criar(user.Email ?? string.Empty);
            if (!emailResult.Sucesso || emailResult.Valor is null)
            {
                continue;
            }

            usuarios.Add(CriarUsuarioDominio(user, emailResult.Valor, []));
        }

        return usuarios.AsReadOnly();
    }

    /// <inheritdoc />
    public async Task<DomainResult<Usuario>> CriarAsync(Email email, string senha, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(email);
        cancellationToken.ThrowIfCancellationRequested();

        var identityUser = new IdentityUser
        {
            UserName = email.Endereco,
            Email = email.Endereco,
            EmailConfirmed = true
        };

        var result = await _userManager.CreateAsync(identityUser, senha);
        if (!result.Succeeded)
        {
            return DomainResult<Usuario>.Falha(result.Errors.Select(e => e.Description));
        }

        await _userManager.SetLockoutEnabledAsync(identityUser, false);
        var usuario = await MapearParaDominioAsync(identityUser);
        return DomainResult<Usuario>.Ok(usuario);
    }

    /// <inheritdoc />
    public async Task<DomainResult<Usuario>> ValidarCredenciaisAsync(Email email, string senha, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(email);
        cancellationToken.ThrowIfCancellationRequested();

        var result = await _signInManager.PasswordSignInAsync(
            email.Endereco,
            senha,
            isPersistent: false,
            lockoutOnFailure: true);

        if (result.Succeeded)
        {
            var user = await _userManager.FindByEmailAsync(email.Endereco);
            if (user is null)
            {
                return DomainResult<Usuario>.Falha("Usuário ou senha estão incorretos");
            }

            var usuario = await MapearParaDominioAsync(user);
            return DomainResult<Usuario>.Ok(usuario);
        }

        if (result.IsLockedOut)
        {
            return DomainResult<Usuario>.Falha("Essa conta está bloqueada");
        }

        if (result.IsNotAllowed)
        {
            return DomainResult<Usuario>.Falha("Essa conta não tem permissão para fazer login");
        }

        if (result.RequiresTwoFactor)
        {
            return DomainResult<Usuario>.Falha("É necessário confirmar o login no seu segundo fator de autenticação");
        }

        return DomainResult<Usuario>.Falha("Usuário ou senha estão incorretos");
    }

    /// <inheritdoc />
    public async Task<DomainResult> AtribuirRoleAsync(Guid usuarioId, RoleUsuario role, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var user = await _userManager.FindByIdAsync(usuarioId.ToString());
        if (user is null)
        {
            return DomainResult.Falha("Usuário não encontrado.");
        }

        var nomeRole = role.ToString();
        if (!await _roleManager.RoleExistsAsync(nomeRole))
        {
            var createRoleResult = await _roleManager.CreateAsync(new IdentityRole(nomeRole));
            if (!createRoleResult.Succeeded)
            {
                return DomainResult.Falha(createRoleResult.Errors.Select(e => e.Description));
            }
        }

        var rolesAtuais = await _userManager.GetRolesAsync(user);
        if (rolesAtuais.Count > 0)
        {
            var removeResult = await _userManager.RemoveFromRolesAsync(user, rolesAtuais);
            if (!removeResult.Succeeded)
            {
                return DomainResult.Falha(removeResult.Errors.Select(e => e.Description));
            }
        }

        var addResult = await _userManager.AddToRoleAsync(user, nomeRole);
        return addResult.Succeeded
            ? DomainResult.Ok()
            : DomainResult.Falha(addResult.Errors.Select(e => e.Description));
    }

    /// <inheritdoc />
    public async Task<DomainResult> AtualizarSenhaAsync(Guid usuarioId, string senhaAtual, string novaSenha, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var user = await _userManager.FindByIdAsync(usuarioId.ToString());
        if (user is null)
        {
            return DomainResult.Falha("Usuário não encontrado.");
        }

        var result = await _userManager.ChangePasswordAsync(user, senhaAtual, novaSenha);
        return result.Succeeded
            ? DomainResult.Ok()
            : DomainResult.Falha(result.Errors.Select(e => e.Description));
    }

    /// <inheritdoc />
    public async Task<DomainResult> RedefinirSenhaAsync(Guid usuarioId, string novaSenha, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var user = await _userManager.FindByIdAsync(usuarioId.ToString());
        if (user is null)
        {
            return DomainResult.Falha("Usuário não encontrado.");
        }

        if (await _userManager.HasPasswordAsync(user))
        {
            var removeResult = await _userManager.RemovePasswordAsync(user);
            if (!removeResult.Succeeded)
            {
                return DomainResult.Falha(removeResult.Errors.Select(e => e.Description));
            }
        }

        var addResult = await _userManager.AddPasswordAsync(user, novaSenha);
        return addResult.Succeeded
            ? DomainResult.Ok()
            : DomainResult.Falha(addResult.Errors.Select(e => e.Description));
    }

    private async Task<Usuario> MapearParaDominioAsync(IdentityUser user)
    {
        var emailResult = Email.Criar(user.Email ?? user.UserName ?? string.Empty);
        if (!emailResult.Sucesso || emailResult.Valor is null)
        {
            throw new InvalidOperationException($"O usuário '{user.Id}' possui um e-mail inválido.");
        }

        var roleNames = await _userManager.GetRolesAsync(user);
        var roles = new List<RoleUsuario>();
        foreach (var roleName in roleNames)
        {
            if (Enum.TryParse<RoleUsuario>(roleName, ignoreCase: true, out var parsedRole))
            {
                roles.Add(parsedRole);
            }
        }

        return CriarUsuarioDominio(user, emailResult.Valor, roles);
    }

    private static Usuario CriarUsuarioDominio(IdentityUser user, Email email, IEnumerable<RoleUsuario> roles)
    {
        var id = Guid.TryParse(user.Id, out var parsedId)
            ? parsedId
            : throw new InvalidOperationException($"O identificador '{user.Id}' não é um GUID válido.");

        var bloqueado = user.LockoutEnabled
            && user.LockoutEnd.HasValue
            && user.LockoutEnd.Value > DateTimeOffset.UtcNow;

        return new Usuario(
            id,
            email,
            emailConfirmado: user.EmailConfirmed,
            bloqueado: bloqueado,
            roles: roles);
    }
}
