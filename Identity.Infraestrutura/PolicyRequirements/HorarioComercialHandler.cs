using Microsoft.AspNetCore.Authorization;

namespace Identity.Infraestrutura.PolicyRequirements;

/// <summary>
/// Classe para validar horário comercial.
/// </summary>
public class HorarioComercialHandler : AuthorizationHandler<HorarioComercialRequirement>
{
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Inicializa uma nova instância de <see cref="HorarioComercialHandler"/>.
    /// </summary>
    /// <param name="timeProvider">Provedor de data/hora utilizado para avaliar o horário atual.</param>
    public HorarioComercialHandler(TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        _timeProvider = timeProvider;
    }

    /// <inheritdoc />
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, HorarioComercialRequirement requirement)
    {
        var horarioAtual = TimeOnly.FromDateTime(_timeProvider.GetLocalNow().DateTime);
        if (horarioAtual.Hour >= 8 && horarioAtual.Hour <= 18)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
