namespace Identity.Application.DTOs.Response;

/// <summary>
/// Resposta de operações de cadastro e atualização de usuário.
/// </summary>
public class UsuarioCadastroResponse
{
    /// <summary>
    /// Indica se a operação foi realizada com sucesso.
    /// </summary>
    public bool Sucesso { get; private set; }

    /// <summary>
    /// Lista de mensagens de erro ocorridas durante a operação.
    /// </summary>
    public List<string> Erros { get; private set; }

    /// <summary>
    /// Inicializa uma nova instância de <see cref="UsuarioCadastroResponse"/> com a lista de erros vazia.
    /// </summary>
    public UsuarioCadastroResponse() =>
        Erros = new List<string>();

    /// <summary>
    /// Inicializa uma nova instância de <see cref="UsuarioCadastroResponse"/> definindo o indicador de sucesso.
    /// </summary>
    /// <param name="sucesso">Indica se a operação foi bem-sucedida.</param>
    public UsuarioCadastroResponse(bool sucesso = true) : this() =>
        Sucesso = sucesso;
        
    /// <summary>
    /// Método para adicionar uma lista de erros.
    /// </summary>
    /// <param name="erros">Fornecer um <see cref="IEnumerable{T}"/> do tipo <see cref="string"/>.</param>
    public void AdicionarErros(IEnumerable<string> erros) =>
        Erros.AddRange(erros);

    /// <summary>
    /// Método para adicionar erro na lista.
    /// </summary>
    /// <param name="erro">Fornecer a mensagem de erro do tipo <see cref="string"/>.</param>
    public void AdicionarErro(string erro) =>
        Erros.Add(erro);
}