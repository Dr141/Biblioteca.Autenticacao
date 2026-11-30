namespace Identity.Application.DTOs.Response;

/// <summary>
/// Resposta contendo a listagem de usuários cadastrados.
/// </summary>
public class UsuariosResponse
{
    /// <summary>
    /// Indica se a consulta foi realizada com sucesso.
    /// </summary>
    public bool Sucesso => Erros.Count == 0;

    /// <summary>
    /// Lista de mensagens de erro ocorridas durante a consulta.
    /// </summary>
    public List<string> Erros { get; private set; }

    /// <summary>
    /// Dicionário de usuários indexado por e-mail, indicando se o e-mail foi confirmado.
    /// </summary>
    public Dictionary<string, bool> Usuarios { get; private set; }

    /// <summary>
    /// Inicializa uma nova instância de <see cref="UsuariosResponse"/> com coleções vazias.
    /// </summary>
    public UsuariosResponse()
    {
        Erros = new List<string>();
        Usuarios = new Dictionary<string, bool>();
    }

    /// <summary>
    /// Método para adicionar erro na lista.
    /// </summary>
    /// <param name="erro">Fornecer a mensagem de erro do tipo <see cref="string"/>.</param>
    public void AdicionarErro(string erro) =>
        Erros.Add(erro);

    /// <summary>
    /// Método para adicionar usuário na lista.
    /// </summary>
    /// <param name="email">Fornecer o e-mail do usuário com o tipo <see cref="string"/>.</param>
    /// <param name="emailConfirmado">Informar se o e-mail foi confirmado.</param>
    public void AdicionarUsuario(string email, bool emailConfirmado) =>
        Usuarios.Add(email, emailConfirmado);
}
