using Identity.Domain.ValueObjects;

namespace Identity.Domain.Tests.ValueObjects;

[TestClass]
public sealed class EmailTests
{
    [TestMethod]
    public void Construtor_DeveNormalizarTrimELowerCase_QuandoEmailValido()
    {
        var email = new Email("  Usuario.Teste@Dominio.COM  ");

        Assert.AreEqual("usuario.teste@dominio.com", email.Endereco);
        Assert.AreEqual("usuario.teste@dominio.com", email.ToString());
    }

    [DataTestMethod]
    [DataRow("")]
    [DataRow("   ")]
    [DataRow("invalido")]
    [DataRow("sem-arroba.com")]
    [DataRow("usuario@")]
    [DataRow("@dominio.com")]
    [DataRow("usuario@dominio")]
    [DataRow("usuario @dominio.com")]
    public void Construtor_DeveLancarArgumentException_QuandoEmailInvalido(string enderecoInvalido)
    {
        Assert.ThrowsException<ArgumentException>(() => new Email(enderecoInvalido));
    }

    [TestMethod]
    public void Construtor_DeveLancarArgumentException_QuandoEmailNulo()
    {
        Assert.ThrowsException<ArgumentException>(() => new Email(null!));
    }

    [TestMethod]
    public void Criar_DeveRetornarSucessoComEmailNormalizado_QuandoValido()
    {
        var resultado = Email.Criar("  Admin@Empresa.Com.Br ");

        Assert.IsTrue(resultado.Sucesso);
        Assert.IsNotNull(resultado.Valor);
        Assert.AreEqual("admin@empresa.com.br", resultado.Valor.Endereco);
        Assert.AreEqual(0, resultado.Erros.Count);
    }

    [DataTestMethod]
    [DataRow(null)]
    [DataRow("")]
    [DataRow("   ")]
    [DataRow("formato-invalido")]
    public void Criar_DeveRetornarFalha_QuandoInvalido(string? enderecoInvalido)
    {
        var resultado = Email.Criar(enderecoInvalido);

        Assert.IsFalse(resultado.Sucesso);
        Assert.IsNull(resultado.Valor);
        Assert.IsTrue(resultado.Erros.Count > 0);
    }

    [TestMethod]
    public void IgualdadeDeValor_DeveConsiderarIguaisEmailsEquivalentes()
    {
        var email1 = new Email("Teste@Exemplo.com");
        var email2 = new Email("  teste@exemplo.COM ");
        var email3 = new Email("outro@exemplo.com");

        Assert.AreEqual(email1, email2);
        Assert.IsTrue(email1 == email2);
        Assert.IsFalse(email1 != email2);
        Assert.AreEqual(email1.GetHashCode(), email2.GetHashCode());

        Assert.AreNotEqual(email1, email3);
        Assert.IsTrue(email1 != email3);
        Assert.IsFalse(email1.Equals(null));
    }
}
