namespace Identity.Application.Enums;

/// <summary>
/// Perfis de acesso (roles) disponíveis para os usuários.
/// </summary>
public enum Roles
{
    /// <summary>
    /// Perfil com acesso administrativo completo.
    /// </summary>
    Administrador,
    /// <summary>
    /// Perfil com acesso apenas para consulta.
    /// </summary>
    Consulta,
    /// <summary>
    /// Perfil de usuário comum.
    /// </summary>
    Comum 
}
