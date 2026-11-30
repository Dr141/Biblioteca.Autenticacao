using System.Text.Json.Serialization;

namespace Identity.Application.DTOs.Response;

/// <summary>
/// Resposta da operação de autenticação (login) de usuário.
/// </summary>
public class UsuarioLoginResponse
{
    /// <summary>
    /// Indica se a autenticação foi realizada com sucesso.
    /// </summary>
    public bool Sucesso => Erros.Count == 0;

    /// <summary>
    /// Token de acesso JWT gerado para o usuário autenticado.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AccessToken { get; private set; }

    /// <summary>
    /// Token de atualização (refresh token) gerado para o usuário autenticado.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RefreshToken { get; private set; }

    /// <summary>
    /// Lista de mensagens de erro ocorridas durante a autenticação.
    /// </summary>
    public List<string> Erros { get; private set; }

    /// <summary>
    /// Inicializa uma nova instância de <see cref="UsuarioLoginResponse"/> com a lista de erros vazia.
    /// </summary>
    public UsuarioLoginResponse() =>
        Erros = new List<string>();

    /// <summary>
    /// Inicializa uma nova instância de <see cref="UsuarioLoginResponse"/> para uma autenticação bem-sucedida.
    /// </summary>
    /// <param name="sucesso">Indica se a autenticação foi bem-sucedida.</param>
    /// <param name="accessToken">Token de acesso JWT.</param>
    /// <param name="refreshToken">Token de atualização.</param>
    public UsuarioLoginResponse(bool sucesso, string accessToken, string refreshToken) : this()
    {
        if (!sucesso)
        {
            throw new ArgumentException("Para respostas de falha, utilize o construtor padrão e AdicionarErro.", nameof(sucesso));
        }

        AccessToken = accessToken;
        RefreshToken = refreshToken;
    }

    /// <summary>
    /// Método para adicionar erro na lista.
    /// </summary>
    /// <param name="erro">Fornecer a mensagem de erro do tipo <see cref="string"/>.</param>
    public void AdicionarErro(string erro) =>
        Erros.Add(erro);

    /// <summary>
    /// Método para adicionar uma lista de erros.
    /// </summary>
    /// <param name="erros">Fornecer um <see cref="IEnumerable{T}"/> do tipo <see cref="string"/>.</param>
    public void AdicionarErros(IEnumerable<string> erros) =>
        Erros.AddRange(erros);
}