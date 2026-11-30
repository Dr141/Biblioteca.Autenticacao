using System.ComponentModel.DataAnnotations;

namespace Identity.Application.DTOs.Request;

/// <summary>
/// Requisição para cadastro de um novo usuário.
/// </summary>
public class UsuarioCadastroRequest
{
    /// <summary>
    /// E-mail do usuário a ser cadastrado.
    /// </summary>
    [Required(ErrorMessage = "O campo {0} é obrigatório")]
    [EmailAddress(ErrorMessage = "O campo {0} é inválido")]
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// Senha de acesso do usuário.
    /// </summary>
    [Required(ErrorMessage = "O campo {0} é obrigatório")]
    [StringLength(50, ErrorMessage = "O campo {0} deve ter entre {2} e {1} caracteres", MinimumLength = 6)]
    public string Senha { get; set; } = string.Empty;

    /// <summary>
    /// Confirmação da senha de acesso.
    /// </summary>
    [Compare(nameof(Senha), ErrorMessage = "As senhas devem ser iguais")]
    public string SenhaConfirmacao { get; set; } = string.Empty;
}
