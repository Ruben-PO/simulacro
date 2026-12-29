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

```bash
az login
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
A=azure.impact.resource-lock
uv run simulacro instalar $A
mise x -- uv run simulacro atacar $A
uv run simulacro evaluar $A
uv run simulacro capturar $A     # registros reales, anonimizados, en salida/ataque.json
uv run simulacro retirar $A
```

Revisa `salida/ataque.json` y ponlo en lugar del registro sintético. Después prueba el botón: *Actions → Simulacro real → Run workflow*.

La primera vez, los registros pueden tardar más de lo normal en empezar a llegar. Si sale «sin conclusión», repite `evaluar` más tarde con el mismo archivo de ejecución.

## Destruirlo todo

```bash
uv run simulacro barrer
cd infra && mise x -- terraform destroy
```
