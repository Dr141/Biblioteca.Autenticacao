namespace Identity.Domain.Common;

/// <summary>
/// Representa o resultado de uma operação de domínio sem valor de retorno.
/// </summary>
public class DomainResult
{
    /// <summary>
    /// Indica se a operação foi concluída com sucesso.
    /// </summary>
    public bool Sucesso { get; }

    /// <summary>
    /// Lista de mensagens de erro associadas à falha da operação.
    /// </summary>
    public IReadOnlyCollection<string> Erros { get; }

    /// <summary>
    /// Inicializa uma nova instância de <see cref="DomainResult"/>.
    /// </summary>
    /// <param name="sucesso">Indica se a operação obteve sucesso.</param>
    /// <param name="erros">Coleção de erros ocorridos, quando houver falha.</param>
    protected DomainResult(bool sucesso, IEnumerable<string>? erros = null)
    {
        Sucesso = sucesso;
        Erros = erros?
            .Where(e => !string.IsNullOrWhiteSpace(e))
            .ToArray()
            ?? [];
    }

    /// <summary>
    /// Cria um resultado de sucesso.
    /// </summary>
    /// <returns>Instância de <see cref="DomainResult"/> representando sucesso.</returns>
    public static DomainResult Ok() => new(true);

    /// <summary>
    /// Cria um resultado de falha com os erros informados.
    /// </summary>
    /// <param name="erros">Mensagens de erro da operação.</param>
    /// <returns>Instância de <see cref="DomainResult"/> representando falha.</returns>
    public static DomainResult Falha(params string[] erros) => new(false, erros);

    /// <summary>
    /// Cria um resultado de falha com a coleção de erros informada.
    /// </summary>
    /// <param name="erros">Coleção de mensagens de erro da operação.</param>
    /// <returns>Instância de <see cref="DomainResult"/> representando falha.</returns>
    public static DomainResult Falha(IEnumerable<string> erros) => new(false, erros);
}

/// <summary>
/// Representa o resultado de uma operação de domínio com valor de retorno.
/// </summary>
/// <typeparam name="T">Tipo do valor retornado em caso de sucesso.</typeparam>
public sealed class DomainResult<T> : DomainResult
{
    /// <summary>
    /// Valor retornado pela operação quando <see cref="DomainResult.Sucesso"/> é verdadeiro.
    /// </summary>
    public T? Valor { get; }

    private DomainResult(bool sucesso, T? valor, IEnumerable<string>? erros = null)
        : base(sucesso, erros)
    {
        Valor = valor;
    }

    /// <summary>
    /// Cria um resultado de sucesso contendo o valor informado.
    /// </summary>
    /// <param name="valor">Valor resultante da operação.</param>
    /// <returns>Instância de <see cref="DomainResult{T}"/> representando sucesso.</returns>
    public static DomainResult<T> Ok(T valor) => new(true, valor);

    /// <summary>
    /// Cria um resultado de falha com os erros informados.
    /// </summary>
    /// <param name="erros">Mensagens de erro da operação.</param>
    /// <returns>Instância de <see cref="DomainResult{T}"/> representando falha.</returns>
    public static new DomainResult<T> Falha(params string[] erros) => new(false, default, erros);

    /// <summary>
    /// Cria um resultado de falha com a coleção de erros informada.
    /// </summary>
    /// <param name="erros">Coleção de mensagens de erro da operação.</param>
    /// <returns>Instância de <see cref="DomainResult{T}"/> representando falha.</returns>
    public static new DomainResult<T> Falha(IEnumerable<string> erros) => new(false, default, erros);
}
