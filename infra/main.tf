# Base del laboratorio. Se crea una vez, desde tu ordenador, y se queda:
# Azure Activity es gratis en Sentinel, así que en reposo no gasta.
# Los recursos que sí se atacan los crea y los borra Stratus en cada ejecución.

terraform {
  required_version = ">= 1.9"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.16"
    }
  }
}

provider "azurerm" {
  subscription_id = var.suscripcion
  features {
    log_analytics_workspace {
      # Sin esto, el nombre queda reservado 14 días después de destruir.
      permanently_delete_on_destroy = true
    }
  }
}

locals {
  ambito = "/subscriptions/${var.suscripcion}"
}

resource "azurerm_resource_group" "base" {
  name     = "rg-simulacro"
  location = var.region
  # El programa busca esta etiqueta y se niega a atacar si no la encuentra.
  tags = { simulacro = "laboratorio" }
}

resource "azurerm_log_analytics_workspace" "base" {
  name                = "log-simulacro"
  resource_group_name = azurerm_resource_group.base.name
  location            = azurerm_resource_group.base.location
  sku                 = "PerGB2018"
  retention_in_days   = 30
  # Tope diario: a diferencia de la alerta de presupuesto, este sí corta.
  daily_quota_gb = 0.5
}

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "base" {
  workspace_id = azurerm_log_analytics_workspace.base.id
}

resource "azurerm_monitor_diagnostic_setting" "actividad" {
  name                       = "simulacro-actividad"
  target_resource_id         = local.ambito
  log_analytics_workspace_id = azurerm_log_analytics_workspace.base.id

  dynamic "enabled_log" {
    for_each = ["Administrative", "Security", "Policy", "Alert"]
    content {
      category = enabled_log.value
    }
  }
}

# Auditoría de Entra ID: cambios en aplicaciones y en permisos de toda la cuenta.
# Los inicios de sesión no se envían: piden licencia P1 o P2.
resource "azurerm_monitor_aad_diagnostic_setting" "entra" {
  name                       = "simulacro-entra"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.base.id

  enabled_log {
    category = "AuditLogs"
  }
}

resource "azurerm_consumption_budget_subscription" "aviso" {
  name            = "simulacro-presupuesto"
  subscription_id = local.ambito
  amount          = var.presupuesto_mensual
  time_grain      = "Monthly"

  time_period {
    start_date = formatdate("YYYY-MM-01'T'00:00:00'Z'", timestamp())
  }

  dynamic "notification" {
    for_each = [50, 100]
    content {
      operator       = "GreaterThan"
      threshold      = notification.value
      contact_emails = [var.correo_avisos]
    }
  }

  lifecycle {
    ignore_changes = [time_period]
  }
}
