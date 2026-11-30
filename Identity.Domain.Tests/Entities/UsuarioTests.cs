using Identity.Domain.Entities;
using Identity.Domain.Enums;
using Identity.Domain.ValueObjects;

namespace Identity.Domain.Tests.Entities;

[TestClass]
public sealed class UsuarioTests
{
    [TestMethod]
    public void Construtor_DeveInicializarComValoresPadrao_QuandoParametrosOpcionaisOmitidos()
    {
        var id = Guid.NewGuid();
        var email = new Email("usuario@teste.com");

        var usuario = new Usuario(id, email);

        Assert.AreEqual(id, usuario.Id);
        Assert.AreEqual(email, usuario.Email);
        Assert.IsFalse(usuario.EmailConfirmado);
        Assert.IsFalse(usuario.Bloqueado);
        Assert.AreEqual(0, usuario.Roles.Count);
    }

    [TestMethod]
    public void Construtor_DeveLancarArgumentException_QuandoIdVazio()
    {
        var email = new Email("usuario@teste.com");

        Assert.ThrowsException<ArgumentException>(() => new Usuario(Guid.Empty, email));
    }

    [TestMethod]
    public void Construtor_DeveLancarArgumentNullException_QuandoEmailNulo()
    {
        Assert.ThrowsException<ArgumentNullException>(() => new Usuario(Guid.NewGuid(), null!));
    }

    [TestMethod]
    public void Construtor_DeveRemoverRolesDuplicadas_QuandoInformadasNaCriacao()
    {
        var usuario = new Usuario(
            Guid.NewGuid(),
            new Email("admin@teste.com"),
            roles: [RoleUsuario.Administrador, RoleUsuario.Administrador, RoleUsuario.Consulta]);

        Assert.AreEqual(2, usuario.Roles.Count);
        CollectionAssert.Contains(usuario.Roles.ToList(), RoleUsuario.Administrador);
        CollectionAssert.Contains(usuario.Roles.ToList(), RoleUsuario.Consulta);
    }

    [TestMethod]
    public void AtribuirRole_DeveAdicionarRoleSemDuplicar()
    {
        var usuario = new Usuario(Guid.NewGuid(), new Email("comum@teste.com"));

        usuario.AtribuirRole(RoleUsuario.Comum);
        usuario.AtribuirRole(RoleUsuario.Comum);
        usuario.AtribuirRole(RoleUsuario.Consulta);

        Assert.AreEqual(2, usuario.Roles.Count);
        CollectionAssert.Contains(usuario.Roles.ToList(), RoleUsuario.Comum);
        CollectionAssert.Contains(usuario.Roles.ToList(), RoleUsuario.Consulta);
    }

    [TestMethod]
    public void ConfirmarEmail_DeveMarcarEmailConfirmadoComoVerdadeiro()
    {
        var usuario = new Usuario(Guid.NewGuid(), new Email("usuario@teste.com"));

        usuario.ConfirmarEmail();

        Assert.IsTrue(usuario.EmailConfirmado);
    }

    [TestMethod]
    public void BloquearEDesbloquear_DevemAtualizarEstadoBloqueado()
    {
        var usuario = new Usuario(Guid.NewGuid(), new Email("usuario@teste.com"));

        usuario.Bloquear();
        Assert.IsTrue(usuario.Bloqueado);

        usuario.Desbloquear();
        Assert.IsFalse(usuario.Bloqueado);
    }
}
