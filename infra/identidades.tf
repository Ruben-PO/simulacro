# Dos identidades sin contraseña: GitHub demuestra quién es con OIDC.
#   atacante:  crea la víctima y la ataca. Es Contributor de toda la suscripción
#              porque Stratus crea sus propios grupos; por eso la cuenta va aparte.
#   evaluador: instala la regla y lee los registros, solo en rg-simulacro.

resource "azurerm_user_assigned_identity" "github" {
  for_each            = toset(["atacante", "evaluador"])
  name                = "id-simulacro-${each.key}"
  resource_group_name = azurerm_resource_group.base.name
  location            = azurerm_resource_group.base.location
}

resource "azurerm_federated_identity_credential" "github" {
  for_each                  = azurerm_user_assigned_identity.github
  name                      = "github-${each.key}"
  user_assigned_identity_id = each.value.id
  issuer                    = "https://token.actions.githubusercontent.com"
  audience                  = ["api://AzureADTokenExchange"]
  # Cada identidad solo vale en su «environment» de este repositorio.
  subject = "repo:${var.repositorio}:environment:${each.key}"
}

locals {
  permisos = {
    # Contributor no puede tocar bloqueos: hace falta el segundo rol.
    atacante_recursos = { quien = "atacante", rol = "Contributor", donde = local.ambito }
    atacante_bloqueos = { quien = "atacante", rol = "Locks Contributor", donde = local.ambito }
    evaluador = {
      quien = "evaluador", rol = "Microsoft Sentinel Contributor", donde = azurerm_resource_group.base.id
    }
  }
}

resource "azurerm_role_assignment" "github" {
  for_each             = local.permisos
  scope                = each.value.donde
  role_definition_name = each.value.rol
  principal_id         = azurerm_user_assigned_identity.github[each.value.quien].principal_id
  principal_type       = "ServicePrincipal"
}
