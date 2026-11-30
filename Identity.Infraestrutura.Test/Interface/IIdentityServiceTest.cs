namespace Identity.Infraestrutura.Test.Interface;

public interface IIdentityServiceTest
{
    Task CadastrarUsuarioTest();
    Task LoginTest();
    Task AtualizarPermissaoTest();
    Task AtualizarSenhaTest();
    Task AtualizarSenhaInternoTest();
    Task ObterTodosUsuariosTest();
}
