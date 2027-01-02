# Puesta en marcha

Solo se hace una vez.

## 1. Herramientas

```bash
sudo pacman -S azure-cli
mise trust && mise install      # Terraform y Stratus, en las versiones del proyecto
uv sync
```

## 2. Cuenta de Azure

Crea una cuenta **personal** nueva en <https://azure.microsoft.com/free>. Pide tarjeta. No uses la del trabajo ni la de clase.

Azure exige verificación en dos pasos para crear o borrar recursos. Actívala en la cuenta y entra pidiéndola de forma explícita:

```bash
az logout
az login --tenant TU-DOMINIO.onmicrosoft.com --scope "https://management.core.windows.net//.default" \
  --claims-challenge "$(printf '{"access_token":{"acrs":{"essential":true,"values":["p1"]}}}' | base64 -w0)"
az account show --query "{nombre:name, id:id, usuario:user.name}"   # ¿es la del laboratorio?
```

## 3. Repositorio

```bash
gh api repos/Ruben-PO/simulacro --jq '"\(.owner.login)@\(.owner.id)/\(.name)@\(.id)"'
```

Da el valor de `repositorio` para el paso siguiente.

Con GitHub Free, los *environments* y la protección de `main` del paso 5 solo funcionan en repositorios públicos. Antes de llegar ahí, hazlo público o consigue GitHub Pro (gratis para estudiantes con el Student Developer Pack).

## 4. Base del laboratorio

```bash
# En una suscripción nueva estos servicios vienen apagados. Tardan unos minutos.
for s in OperationalInsights SecurityInsights OperationsManagement ManagedIdentity Insights Storage; do
  az provider register --namespace Microsoft.$s
done

cd infra
cp laboratorio.tfvars.ejemplo terraform.tfvars   # y rellénalo
mise x -- terraform init
mise x -- terraform apply
mise x -- terraform output secretos_github
```

## 5. GitHub

En *Settings → Environments* crea `atacante` y `evaluador`. En los dos:

- *Deployment branches*: solo `main`.
- Secretos `AZURE_SUBSCRIPTION_ID`, `AZURE_TENANT_ID` y `AZURE_CLIENT_ID`. Este último es distinto en cada uno.

En *Settings → Rules* protege `main`: exige los controles `reglas` e `infraestructura`.

## 6. Primer simulacro

Hazlo primero a mano, para ver el rastro con tus ojos:

```bash
export AZURE_SUBSCRIPTION_ID=$(az account show --query id -o tsv)
export ARM_SUBSCRIPTION_ID=$AZURE_SUBSCRIPTION_ID   # para el Terraform de Stratus
A=azure.impact.resource-lock
uv run simulacro instalar $A
mise x -- uv run simulacro atacar $A
uv run simulacro evaluar $A
uv run simulacro capturar $A     # registros reales, anonimizados, en salida/ataque.json
uv run simulacro retirar $A
```

Revisa `salida/ataque.json` y ponlo en lugar del registro sintético. Después prueba el botón: *Actions → Simulacro real → Run workflow*. Si está desactivado, pulsa antes *Enable workflow*.

La primera vez, los registros pueden tardar más de lo normal en empezar a llegar. Si sale «sin conclusión», repite `evaluar` más tarde con el mismo archivo de ejecución.

## 7. Variantes, panel e informe

Para medir si una regla resiste cuando el ataque se hace de otra forma:

```bash
mise x -- uv run simulacro resistencia $A --salida salida/$A   # lanza el original y sus variantes
uv run simulacro archivar $A salida/$A/resistencia.json   # guarda el resultado en resultados/
uv run simulacro publicar            # regenera docs/panel.html y docs/INFORME.md
```

`publicar` no escribe ningún dato a mano: todo sale de `resultados/`. Si Stratus deja una técnica «warm» y su limpieza falla, pero en Azure no quedan recursos, borra `~/.stratus-red-team/<técnica>/` para dejarla en frío y reintenta.

## Destruirlo todo

```bash
uv run simulacro barrer
cd infra && mise x -- terraform destroy
```
