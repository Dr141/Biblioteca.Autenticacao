using System.ComponentModel.DataAnnotations;
using Identity.Application.Enums;

namespace Identity.Application.DTOs.Request;

/// <summary>
/// Requisição para atualização de permissões (roles) de um usuário.
/// </summary>
public class UsuarioAtualizarPermissaoRequest
{
    /// <summary>
    /// E-mail do usuário que terá a permissão atualizada.
    /// </summary>
    [Required(ErrorMessage = "O campo {0} é obrigatório")]
    [EmailAddress(ErrorMessage = "O campo {0} é inválido")]
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// Perfil de acesso a ser atribuído ao usuário.
    /// </summary>
    [Required(ErrorMessage = "O campo {0} é obrigatório")]
    public Roles Roles { get; set; }
}
