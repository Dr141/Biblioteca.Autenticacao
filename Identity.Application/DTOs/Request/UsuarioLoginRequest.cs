using System.ComponentModel.DataAnnotations;

namespace Identity.Application.DTOs.Request;

/// <summary>
/// Requisição para autenticação (login) de um usuário.
/// </summary>
public class UsuarioLoginRequest
{
    /// <summary>
    /// E-mail do usuário.
    /// </summary>
    [Required(ErrorMessage = "O campo {0} é obrigatório")]
    [EmailAddress(ErrorMessage = "O campo {0} é inválido")]
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// Senha do usuário.
    /// </summary>
    [Required(ErrorMessage = "O campo {0} é obrigatório")]
    public string Senha { get; set; } = string.Empty;
}
