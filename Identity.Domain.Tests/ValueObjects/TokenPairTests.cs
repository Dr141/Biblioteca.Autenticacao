using Identity.Domain.ValueObjects;

namespace Identity.Domain.Tests.ValueObjects;

[TestClass]
public sealed class TokenPairTests
{
    [TestMethod]
    public void Construtor_DeveAtribuirPropriedades_QuandoValoresValidos()
    {
        var accessExp = new DateTime(2026, 11, 30, 12, 0, 0, DateTimeKind.Utc);
        var refreshExp = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);

        var pair = new TokenPair("access-123", "refresh-456", accessExp, refreshExp);

        Assert.AreEqual("access-123", pair.AccessToken);
        Assert.AreEqual("refresh-456", pair.RefreshToken);
        Assert.AreEqual(accessExp, pair.AccessTokenExpiresAtUtc);
        Assert.AreEqual(refreshExp, pair.RefreshTokenExpiresAtUtc);
    }

    [DataTestMethod]
    [DataRow("", "refresh")]
    [DataRow("   ", "refresh")]
    [DataRow("access", "")]
    [DataRow("access", "   ")]
    public void Construtor_DeveLancarArgumentException_QuandoTokensVazios(string accessToken, string refreshToken)
    {
        var now = DateTime.UtcNow;

        Assert.ThrowsException<ArgumentException>(() =>
            new TokenPair(accessToken, refreshToken, now.AddMinutes(15), now.AddDays(7)));
    }

    [TestMethod]
    public void Construtor_DeveLancarArgumentNullException_QuandoTokensNulos()
    {
        var now = DateTime.UtcNow;

        Assert.ThrowsException<ArgumentNullException>(() =>
            new TokenPair(null!, "refresh", now.AddMinutes(15), now.AddDays(7)));
        Assert.ThrowsException<ArgumentNullException>(() =>
            new TokenPair("access", null!, now.AddMinutes(15), now.AddDays(7)));
    }

    [TestMethod]
    public void IgualdadeDeValor_DeveCompararTodosOsCampos()
    {
        var accessExp = new DateTime(2026, 11, 30, 12, 0, 0, DateTimeKind.Utc);
        var refreshExp = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);

        var pair1 = new TokenPair("access", "refresh", accessExp, refreshExp);
        var pair2 = new TokenPair("access", "refresh", accessExp, refreshExp);
        var pair3 = new TokenPair("other", "refresh", accessExp, refreshExp);

        Assert.AreEqual(pair1, pair2);
        Assert.IsTrue(pair1 == pair2);
        Assert.AreEqual(pair1.GetHashCode(), pair2.GetHashCode());

        Assert.AreNotEqual(pair1, pair3);
        Assert.IsTrue(pair1 != pair3);
        Assert.IsFalse(pair1.Equals(null));
    }
}
