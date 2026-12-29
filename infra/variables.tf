variable "suscripcion" {
  description = "Id de la suscripción del laboratorio. Nunca una de trabajo."
  type        = string
}

variable "correo_avisos" {
  description = "Correo que recibe la alerta de presupuesto."
  type        = string
}

variable "repositorio" {
  description = "Repositorio tal como lo presenta GitHub en el token OIDC."
  type        = string
}

variable "region" {
  description = "Debe tener Sentinel (Spain Central no lo tiene) y admitir suscripciones nuevas (West Europe no lo hace)."
  type        = string
  default     = "francecentral"
}

variable "presupuesto_mensual" {
  description = "En la moneda de la suscripción."
  type        = number
  default     = 5
}
