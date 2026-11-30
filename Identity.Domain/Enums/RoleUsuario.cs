namespace Identity.Domain.Enums;

/// <summary>
/// Perfis de acesso disponíveis para os usuários do sistema.
/// </summary>
public enum RoleUsuario
{
    /// <summary>
    /// Usuário com acesso administrativo completo.
    /// </summary>
    Administrador,

    /// <summary>
    /// Usuário com permissão somente de consulta.
    /// </summary>
    Consulta,

    /// <summary>
    /// Usuário padrão do sistema.
    /// </summary>
    Comum
}
