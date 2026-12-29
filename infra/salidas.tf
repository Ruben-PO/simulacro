output "secretos_github" {
  description = "Valores para los environments de GitHub."
  value = {
    AZURE_SUBSCRIPTION_ID     = var.suscripcion
    AZURE_TENANT_ID           = azurerm_user_assigned_identity.github["atacante"].tenant_id
    AZURE_CLIENT_ID_atacante  = azurerm_user_assigned_identity.github["atacante"].client_id
    AZURE_CLIENT_ID_evaluador = azurerm_user_assigned_identity.github["evaluador"].client_id
  }
}
