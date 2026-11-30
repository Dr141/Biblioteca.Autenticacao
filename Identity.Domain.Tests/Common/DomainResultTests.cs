using Identity.Domain.Common;

namespace Identity.Domain.Tests.Common;

[TestClass]
public sealed class DomainResultTests
{
    [TestMethod]
    public void Ok_SemTipo_DeveRetornarSucessoSemErros()
    {
        var resultado = DomainResult.Ok();

        Assert.IsTrue(resultado.Sucesso);
        Assert.AreEqual(0, resultado.Erros.Count);
    }

    [TestMethod]
    public void Falha_SemTipo_DeveRetornarFalhaComErrosInformados()
    {
        var resultado = DomainResult.Falha("Erro 1", "Erro 2");

        Assert.IsFalse(resultado.Sucesso);
        Assert.AreEqual(2, resultado.Erros.Count);
        CollectionAssert.Contains(resultado.Erros.ToList(), "Erro 1");
        CollectionAssert.Contains(resultado.Erros.ToList(), "Erro 2");
    }

    [TestMethod]
    public void Falha_ComColecao_DeveIgnorarErrosVaziosOuNulos()
    {
        IEnumerable<string> erros = ["Erro válido", "", "   "];
        var resultado = DomainResult.Falha(erros);

        Assert.IsFalse(resultado.Sucesso);
        Assert.AreEqual(1, resultado.Erros.Count);
        Assert.AreEqual("Erro válido", resultado.Erros.Single());
    }

    [TestMethod]
    public void Ok_Generico_DeveRetornarSucessoComValorESemErros()
    {
        var resultado = DomainResult<int>.Ok(42);

        Assert.IsTrue(resultado.Sucesso);
        Assert.AreEqual(42, resultado.Valor);
        Assert.AreEqual(0, resultado.Erros.Count);
    }

    [TestMethod]
    public void Falha_Generico_DeveRetornarFalhaComValorPadraoEErros()
    {
        var resultado = DomainResult<string>.Falha("Falha de validação");

        Assert.IsFalse(resultado.Sucesso);
        Assert.IsNull(resultado.Valor);
        Assert.AreEqual(1, resultado.Erros.Count);
        Assert.AreEqual("Falha de validação", resultado.Erros.Single());
    }

    [TestMethod]
    public void Falha_GenericoComColecao_DeveRetornarFalhaComErros()
    {
        IEnumerable<string> erros = ["Erro A", "Erro B"];
        var resultado = DomainResult<string>.Falha(erros);

        Assert.IsFalse(resultado.Sucesso);
        Assert.IsNull(resultado.Valor);
        Assert.AreEqual(2, resultado.Erros.Count);
    }
}
