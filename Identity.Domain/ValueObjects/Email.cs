using System.Text.RegularExpressions;
using Identity.Domain.Common;

namespace Identity.Domain.ValueObjects;

/// <summary>
/// Value Object que representa um endereço de e-mail válido e normalizado.
/// </summary>
public sealed partial class Email : IEquatable<Email>
{
    [GeneratedRegex(@"^[^@\s]+@[^@\s]+\.[^@\s]+$", RegexOptions.Compiled | RegexOptions.CultureInvariant)]
    private static partial Regex EmailRegex();

    /// <summary>
    /// Endereço de e-mail normalizado em letras minúsculas e sem espaços nas extremidades.
    /// </summary>
    public string Endereco { get; }

    /// <summary>
    /// Inicializa uma nova instância de <see cref="Email"/> validando e normalizando o endereço informado.
    /// </summary>
    /// <param name="endereco">Endereço de e-mail a ser validado.</param>
    /// <exception cref="ArgumentException">Lançada quando o e-mail é nulo, vazio ou possui formato inválido.</exception>
    public Email(string endereco)
    {
        if (string.IsNullOrWhiteSpace(endereco))
        {
            throw new ArgumentException("O endereço de e-mail não pode ser vazio.", nameof(endereco));
        }

        var normalizado = endereco.Trim().ToLowerInvariant();
        if (!EmailRegex().IsMatch(normalizado))
        {
            throw new ArgumentException("O endereço de e-mail informado é inválido.", nameof(endereco));
        }

        Endereco = normalizado;
    }

    /// <summary>
    /// Tenta criar uma instância de <see cref="Email"/> retornando um <see cref="DomainResult{Email}"/>.
    /// </summary>
    /// <param name="endereco">Endereço de e-mail a ser validado.</param>
    /// <returns>Resultado indicando sucesso com o <see cref="Email"/> criado ou falha com a mensagem de erro.</returns>
    public static DomainResult<Email> Criar(string? endereco)
    {
        if (string.IsNullOrWhiteSpace(endereco))
        {
            return DomainResult<Email>.Falha("O endereço de e-mail não pode ser vazio.");
        }

        var normalizado = endereco.Trim().ToLowerInvariant();
        if (!EmailRegex().IsMatch(normalizado))
        {
            return DomainResult<Email>.Falha("O endereço de e-mail informado é inválido.");
        }

        return DomainResult<Email>.Ok(new Email(normalizado));
    }

    /// <inheritdoc />
    public bool Equals(Email? other)
    {
        if (other is null)
        {
            return false;
        }

        return string.Equals(Endereco, other.Endereco, StringComparison.Ordinal);
    }

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is Email other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Endereco);

    /// <inheritdoc />
    public override string ToString() => Endereco;

    /// <summary>
    /// Compara dois objetos <see cref="Email"/> por igualdade de valor.
    /// </summary>
    public static bool operator ==(Email? left, Email? right) => Equals(left, right);

    /// <summary>
    /// Compara dois objetos <see cref="Email"/> por desigualdade de valor.
    /// </summary>
    public static bool operator !=(Email? left, Email? right) => !Equals(left, right);
}
