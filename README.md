# Biblioteca de Autenticação com Identity (.NET 10)

Biblioteca reutilizável para autenticação e autorização baseada em **ASP.NET Core Identity** e **JWT (JSON Web Token)**, construída em **.NET 10** seguindo princípios de **Domain-Driven Design (DDD)**.

---

## Arquitetura (DDD)

A solução está organizada em três camadas principais:

- **`Identity.Domain`**: Camada de domínio contendo entidades e agregados (`Usuario`), objetos de valor (`Email`, `TokenPair`), enums (`RoleUsuario`, `PoliticaAcesso`, `TipoClaim`), resultados de domínio (`DomainResult`) e interfaces de domínio (`IUsuarioIdentityGateway`, `ITokenGenerator`).
- **`Identity.Application`**: Camada de aplicação contendo contratos de serviço (`IIdentityService`), DTOs de entrada e saída (`Request` / `Response`) e definições de aplicação.
- **`Identity.Infraestrutura`**: Camada de infraestrutura contendo o contexto do Entity Framework Core (`IdentityDataContext` com PostgreSQL/Npgsql), implementação de `IIdentityService`, configurações de JWT (`JwtOptions`), políticas de autorização (`HorarioComercialHandler`) e métodos de extensão para injeção de dependência (`AddBibliotecaAutenticacao`).

---

## Instalação via GitHub Packages

Adicione a fonte NuGet do GitHub Packages (substituindo `<SEU_TOKEN>` por um Personal Access Token com permissão `read:packages`) e instale o pacote **`Biblioteca.Autenticacao`**:

```bash
dotnet nuget add source https://nuget.pkg.github.com/Dr141/index.json \
  --name github \
  --username <SEU_USUARIO_GITHUB> \
  --password <SEU_TOKEN> \
  --store-password-in-clear-text

dotnet add package Biblioteca.Autenticacao
```

---

## Configuração Rápida (.NET 10)

### 1. `appsettings.json`

Configure a string de conexão e a seção `JwtOptions`:

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Host=localhost;Port=5432;Database=identity_db;Username=postgres;Password=postgres"
  },
  "JwtOptions": {
    "Issuer": "https://sua-api.exemplo.com",
    "Audience": "https://seu-cliente.exemplo.com",
    "AccessTokenExpiration": 3600,
    "RefreshTokenExpiration": 86400
  }
}
```

### 2. `Program.cs`

Registre a biblioteca no container de DI utilizando `AddBibliotecaAutenticacao`:

```csharp
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddBibliotecaAutenticacao(builder.Configuration, options =>
{
    // Configurações adicionais opcionais (ex.: JwtOptions, DbContext ou SigningCredentials)
});

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();
app.Run();
```

---

## Serviços e Políticas Disponíveis

### `IIdentityService`

Interface principal para gerenciamento de usuários, autenticação e credenciais:

| Método | Descrição |
| --- | --- |
| `CadastrarUsuario` | Realiza o cadastro de um novo usuário no Identity. |
| `Login` | Autentica o usuário e retorna os tokens JWT (`AccessToken` e `RefreshToken`). |
| `AtualizarPermissao` | Adiciona ou atualiza permissões/roles atribuídas ao usuário. |
| `AtualizarSenha` | Atualiza a senha do usuário autenticado. |
| `AtualizarSenhaInterno` | Atualiza a senha de outro usuário (fluxo administrativo/interno). |
| `ObterTodosUsuarios` | Retorna a listagem de usuários cadastrados. |

### Política `HorarioComercial`

A biblioteca disponibiliza a política de autorização **`HorarioComercial`** (`HorarioComercialRequirement` / `HorarioComercialHandler`), que restringe o acesso ao horário comercial (**08:00 às 18:59**, horário local do servidor):

```csharp
[Authorize(Policy = "HorarioComercial")]
[HttpGet("recurso-restrito")]
public IActionResult Get() => Ok();
```

---

## Build, Testes e Publicação NuGet

### Build e Testes Locais

```bash
dotnet restore
dotnet build -c Release
dotnet test
```

### Empacotamento e Publicação (NuGet)

Gere o pacote `.nupkg` em `./artifacts/nuget` e publique no GitHub Packages:

```bash
dotnet pack -c Release -o ./artifacts/nuget

dotnet nuget push ./artifacts/nuget/*.nupkg \
  --source https://nuget.pkg.github.com/Dr141/index.json \
  --api-key <SEU_TOKEN> \
  --skip-duplicate
```
