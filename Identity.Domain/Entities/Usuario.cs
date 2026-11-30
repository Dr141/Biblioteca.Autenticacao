using Identity.Domain.Enums;
using Identity.Domain.ValueObjects;

namespace Identity.Domain.Entities;

/// <summary>
/// Entidade raiz de agregado que representa um usuário no domínio de identidade.
/// </summary>
public sealed class Usuario
{
    private readonly List<RoleUsuario> _roles = [];

    /// <summary>
    /// Identificador único do usuário.
    /// </summary>
    public Guid Id { get; }

    /// <summary>
    /// Endereço de e-mail do usuário.
    /// </summary>
    public Email Email { get; private set; }

    /// <summary>
    /// Indica se o e-mail do usuário foi confirmado.
    /// </summary>
    public bool EmailConfirmado { get; private set; }

    /// <summary>
    /// Perfis atribuídos ao usuário.
    /// </summary>
    public IReadOnlyCollection<RoleUsuario> Roles => _roles.AsReadOnly();

    /// <summary>
    /// Indica se o usuário está bloqueado.
    /// </summary>
    public bool Bloqueado { get; private set; }

    /// <summary>
    /// Inicializa uma nova instância de <see cref="Usuario"/>.
    /// </summary>
    /// <param name="id">Identificador único do usuário.</param>
    /// <param name="email">Endereço de e-mail do usuário.</param>
    /// <param name="emailConfirmado">Indica se o e-mail já foi confirmado.</param>
    /// <param name="bloqueado">Indica se o usuário inicia bloqueado.</param>
    /// <param name="roles">Perfis iniciais atribuídos ao usuário.</param>
    /// <exception cref="ArgumentException">Lançada quando <paramref name="id"/> é vazio.</exception>
    /// <exception cref="ArgumentNullException">Lançada quando <paramref name="email"/> é nulo.</exception>
    public Usuario(
        Guid id,
        Email email,
        bool emailConfirmado = false,
        bool bloqueado = false,
        IEnumerable<RoleUsuario>? roles = null)
    {
        if (id == Guid.Empty)
        {
            throw new ArgumentException("O identificador do usuário não pode ser vazio.", nameof(id));
        }

        ArgumentNullException.ThrowIfNull(email);

        Id = id;
        Email = email;
        EmailConfirmado = emailConfirmado;
        Bloqueado = bloqueado;

        if (roles is not null)
        {
            foreach (var role in roles)
            {
                AtribuirRole(role);
            }
        }
    }

    /// <summary>
    /// Atribui um perfil ao usuário, evitando duplicidades.
    /// </summary>
    /// <param name="role">Perfil a ser atribuído.</param>
    public void AtribuirRole(RoleUsuario role)
    {
        if (!_roles.Contains(role))
        {
            _roles.Add(role);
        }
    }

    /// <summary>
    /// Marca o e-mail do usuário como confirmado.
    /// </summary>
    public void ConfirmarEmail()
    {
        EmailConfirmado = true;
    }

    /// <summary>
    /// Bloqueia o acesso do usuário.
    /// </summary>
    public void Bloquear()
    {
        Bloqueado = true;
    }

    /// <summary>
    /// Desbloqueia o acesso do usuário.
    /// </summary>
    public void Desbloquear()
    {
        Bloqueado = false;
    }
}
