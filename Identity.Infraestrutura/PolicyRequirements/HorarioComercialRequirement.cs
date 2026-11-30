using Microsoft.AspNetCore.Authorization;

namespace Identity.Infraestrutura.PolicyRequirements;

/// <summary>
/// Requisito de autorização que restringe o acesso ao horário comercial.
/// </summary>
public class HorarioComercialRequirement : IAuthorizationRequirement
{
    /// <summary>
    /// Inicializa uma nova instância de <see cref="HorarioComercialRequirement"/>.
    /// </summary>
    public HorarioComercialRequirement() { }
}
