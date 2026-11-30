using System.ComponentModel.DataAnnotations;

namespace Identity.Application.DTOs.Request;

/// <summary>
/// Requisição para atualização da senha de um usuário.
/// </summary>
public class UsuarioAtualizarSenhaRequest
{
    /// <summary>
    /// E-mail do usuário.
    /// </summary>
    [Required(ErrorMessage = "O campo {0} é obrigatório")]
    [EmailAddress(ErrorMessage = "O campo {0} é inválido")]
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// Senha atual do usuário.
    /// </summary>
    [Required(ErrorMessage = "O campo {0} é obrigatório")]
    public string SenhaAtual { get; set; } = string.Empty;

    /// <summary>
    /// Nova senha desejada para o usuário.
    /// </summary>
    [Required(ErrorMessage = "O campo {0} é obrigatório")]
    [StringLength(50, ErrorMessage = "O campo {0} deve ter entre {2} e {1} caracteres", MinimumLength = 6)]
    public string NovaSenha { get; set; } = string.Empty;

    /// <summary>
    /// Confirmação da nova senha.
    /// </summary>
    [Compare(nameof(NovaSenha), ErrorMessage = "As senhas devem ser iguais")]
    public string SenhaConfirmacao { get; set; } = string.Empty;
}
