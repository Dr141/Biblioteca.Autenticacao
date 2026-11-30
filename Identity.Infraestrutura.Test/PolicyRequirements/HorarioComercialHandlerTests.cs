using Identity.Infraestrutura.PolicyRequirements;
using Identity.Infraestrutura.Test.TestHelpers;
using Microsoft.AspNetCore.Authorization;
using System.Security.Claims;

namespace Identity.Infraestrutura.Test.PolicyRequirements;

[TestClass]
public class HorarioComercialHandlerTests
{
    [TestMethod]
    [DataRow(8, 0, true)]
    [DataRow(12, 30, true)]
    [DataRow(18, 59, true)]
    [DataRow(7, 59, false)]
    [DataRow(19, 0, false)]
    [DataRow(0, 0, false)]
    public async Task HandleAsync_DeveValidarHorarioComercialCorretamente(int hora, int minuto, bool deveAutorizar)
    {
        var utcTime = new DateTimeOffset(2026, 11, 30, hora, minuto, 0, TimeSpan.Zero);
        var timeProvider = new FakeTimeProvider(utcTime, TimeZoneInfo.Utc);
        var handler = new HorarioComercialHandler(timeProvider);
        var requirement = new HorarioComercialRequirement();
        var user = new ClaimsPrincipal(new ClaimsIdentity());
        var context = new AuthorizationHandlerContext([requirement], user, resource: null);

        await handler.HandleAsync(context);

        Assert.AreEqual(deveAutorizar, context.HasSucceeded);
    }

    [TestMethod]
    public async Task HandleAsync_DeveRespeitarFusoHorarioLocal()
    {
        // 20:00 UTC em UTC-03:00 equivale a 17:00 local (dentro do horário comercial 08h-18h)
        var utcTime = new DateTimeOffset(2026, 11, 30, 20, 0, 0, TimeSpan.Zero);
        var customTz = TimeZoneInfo.CreateCustomTimeZone("BRT", TimeSpan.FromHours(-3), "BRT", "BRT");
        var timeProvider = new FakeTimeProvider(utcTime, customTz);
        var handler = new HorarioComercialHandler(timeProvider);
        var requirement = new HorarioComercialRequirement();
        var context = new AuthorizationHandlerContext([requirement], new ClaimsPrincipal(), resource: null);

        await handler.HandleAsync(context);

        Assert.IsTrue(context.HasSucceeded);
    }
}
