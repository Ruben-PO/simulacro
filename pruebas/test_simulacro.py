import json

import pytest

from evaluador import ataque as modulo_ataque
from evaluador import cli
from evaluador import evaluar as ev
from evaluador import publicar as pub
from evaluador.azure import Azure, ErrorAzure
from evaluador.catalogo import a_kql, a_sql, buscar_ataque, cargar_ataque, cargar_ataques, como_ataque
from evaluador.cli import anonimizar
from evaluador.sin_azure import eventos_detectados, falsos_conocidos, validar_ataque

ATAQUE = buscar_ataque("azure.impact.resource-lock")
CORR = "aaaaaaaa-0000-0000-0000-000000000001"
EJECUCION = {"ataque": ATAQUE.id, "inicio": "2026-12-29T10:00:00+00:00",
             "fin": "2026-12-29T10:01:00+00:00"}
RASTRO = [{"TimeGenerated": "2026-12-29T10:00:30Z", "Llegada": "2026-12-29T10:06:30.123Z",
           "CorrelationId": CORR, "ActivityStatusValue": "Success"}]


def alerta(corr, hora="2026-12-29T10:12:30Z"):
    detalles = json.dumps({"Custom Details": json.dumps({"Correlacion": [corr]})})
    return {"TimeGenerated": hora, "ExtendedProperties": detalles}


@pytest.mark.parametrize("ataque", cargar_ataques(), ids=lambda a: a.id)
def test_cada_regla_aguanta(ataque):
    assert validar_ataque(ataque) == []


def regla_rota(tmp_path, antes, despues):
    texto = ATAQUE.regla.read_text()
    assert antes in texto
    ruta = tmp_path / "rota.yml"
    ruta.write_text(texto.replace(antes, despues))
    return ruta


def test_una_regla_estropeada_se_nota(tmp_path):
    rota = regla_rota(tmp_path, "LOCKS/DELETE", "LOCKS/DELET")
    evento = {"OperationNameValue": ATAQUE.operacion, "ActivityStatusValue": "Success"}
    assert eventos_detectados(a_sql(ATAQUE.regla), [evento])
    assert not eventos_detectados(a_sql(rota), [evento])


def test_un_campo_sin_mapear_no_se_convierte(tmp_path):
    rota = regla_rota(tmp_path, "operationName:", "campoInventado:")
    with pytest.raises(Exception, match="campoInventado"):
        a_kql(rota)


def test_detectado_con_tiempos():
    assert ev.juzgar(RASTRO, [alerta(CORR)]) == {
        "veredicto": ev.DETECTADO, "retraso_registro_s": 360, "retraso_alerta_s": 720}


def test_una_alerta_ajena_no_cuenta():
    otra = alerta("bbbbbbbb-0000-0000-0000-000000000002")
    assert ev.juzgar(RASTRO, [otra])["veredicto"] == ev.NO_DETECTADO


def test_sin_registro_no_culpa_a_la_regla():
    assert ev.juzgar([], [])["veredicto"] == ev.SIN_REGISTRO


class AzureFalso:
    def __init__(self, respuestas):
        self.respuestas = iter(respuestas)

    def consultar(self, _kql):
        return next(self.respuestas)


def test_reintenta_hasta_que_salta():
    azure = AzureFalso([[], RASTRO, [], RASTRO, [alerta(CORR)]])
    esperas = []
    r = ev.evaluar(azure, ATAQUE, EJECUCION, reloj=lambda: 0, dormir=esperas.append)
    assert r["veredicto"] == ev.DETECTADO and len(esperas) == 2
    assert "Detectado" in ev.resumen_markdown(r)


def test_se_rinde_al_llegar_al_limite():
    horas = iter([0, 10, 10_000])
    azure = AzureFalso([[], []])
    r = ev.evaluar(azure, ATAQUE, EJECUCION, reloj=lambda: next(horas), dormir=lambda _: None)
    assert r["veredicto"] == ev.SIN_REGISTRO
    assert "Sin conclusión" in ev.resumen_markdown(r)


def test_limpia_aunque_falle_el_ataque(monkeypatch):
    ordenes = []

    def falso(orden, _id):
        ordenes.append(orden)
        if orden == "detonate":
            raise RuntimeError("fallo")

    monkeypatch.setattr(modulo_ataque, "_stratus", falso)
    with pytest.raises(RuntimeError):
        modulo_ataque.atacar(ATAQUE, pausa=0)
    assert ordenes == ["warmup", "detonate", "cleanup"]


def test_no_acepta_un_prefijo_peligroso(tmp_path):
    texto = (f"id: x\nnombre: x\nregla: {ATAQUE.regla.name}\n"
             "rastro: {operacion: X, prefijo_grupo: rg-}\n")
    (tmp_path / "x.yml").write_text(texto)
    with pytest.raises(ValueError, match="prefijo_grupo"):
        cargar_ataque(tmp_path / "x.yml")


def test_cuerpo_de_la_regla():
    p = ev.cuerpo_regla(ATAQUE)["properties"]
    assert p["severity"] == "Medium" and p["tactics"] == ["Impact"]
    assert p["queryFrequency"] == "PT5M" and p["queryPeriod"] == "PT1H"
    assert "ingestion_time() > ago(5m) and ingestion_time() <= now()" in p["query"]


def test_anonimizar_mantiene_relaciones():
    limpio = anonimizar(f"{CORR} {CORR.upper()} ana@empresa.es 10.1.2.3")
    a, b, correo, ip = limpio.split()
    assert a == b != CORR and correo == "persona@ejemplo.com" and ip == "192.0.2.1"


def test_anonimizar_quita_el_dominio_de_la_cuenta():
    assert anonimizar('["nombreapellido.onmicrosoft.com"]') == '["ejemplo.onmicrosoft.com"]'


def test_capturar_no_saca_datos_personales(monkeypatch, tmp_path):
    consultas = []

    class Falso:
        def consultar(self, kql):
            consultas.append(kql)
            return [{"Caller": "ana@empresa.es", "CallerIpAddress": "2001:db8:1::7",
                     "CorrelationId": CORR}]

    monkeypatch.setattr(cli, "Azure", Falso)
    (tmp_path / "ejecucion.json").write_text(json.dumps(EJECUCION))
    args = type("Args", (), {"ataque": ATAQUE.id, "salida": tmp_path})
    assert cli.capturar(args) == 0
    guardado = (tmp_path / "ataque.json").read_text()
    assert consultas[0].count("| project") == 1 and "Claims" not in consultas[0]
    for dato in ("ana@", "2001:db8:1::7", CORR):
        assert dato not in guardado


def test_instalar_no_repite_identificador_y_retirar_solo_borra_la_suya(monkeypatch):
    llamadas = []
    reglas = [{"name": "a", "properties": {"displayName": "Mía"}},
              {"name": "b", "properties": {"displayName": "Otra"}}]

    def arm(_self, metodo, ruta, _version, _cuerpo=None):
        llamadas.append((metodo, ruta.rsplit("/", 1)[1]))
        return {"value": reglas}

    monkeypatch.setattr(Azure, "arm", arm)
    azure = Azure("suscripcion")
    azure.instalar_regla({})
    azure.instalar_regla({})
    assert llamadas[0] != llamadas[1]
    assert azure.retirar_regla("Mía") == 1
    assert [n for m, n in llamadas if m == "DELETE"] == ["a"]


def test_no_se_publica_el_enlace_de_descarga(monkeypatch, tmp_path, capsys):
    falso = tmp_path / "stratus"
    falso.write_text("#!/bin/sh\necho 'SAS URL at https://md-x.blob.net/abcd?sv=1&sig=SECRETO'\n"
                     "[ $1 != detonate ]\n")
    falso.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    modulo_ataque._stratus("warmup", "x")
    salida = capsys.readouterr().out
    assert "SAS URL at [enlace oculto]" in salida and "SECRETO" not in salida
    with pytest.raises(modulo_ataque.subprocess.CalledProcessError):
        modulo_ataque._stratus("detonate", "x")


def test_no_se_publican_los_tokens_robados():
    linea = 'az login --federated-token "eyJhbGci.eyJpc3Mi.fir-ma_1" --tenant x'
    assert modulo_ataque.tapar_secretos(linea) == \
        'az login --federated-token "[token oculto]" --tenant x'


def test_espera_entre_preparar_y_atacar(monkeypatch):
    pasos = []
    monkeypatch.setattr(modulo_ataque, "_stratus", lambda orden, _id: pasos.append(orden))
    monkeypatch.setattr(modulo_ataque.time, "sleep", pasos.append)
    modulo_ataque.atacar(buscar_ataque("azure.persistence.backdoor-managed-identity-fic"), pausa=60)
    assert pasos == ["warmup", 300, "detonate", 60, "cleanup"]


def test_los_falsos_positivos_conocidos_se_cuentan():
    """GitHub conectado a Azure deja el mismo rastro que la puerta trasera."""
    ataque = buscar_ataque("azure.persistence.backdoor-managed-identity-fic")
    assert len(falsos_conocidos(ataque)) == 2
    assert falsos_conocidos(ATAQUE) == []


def test_la_otra_via_de_run_command_tambien_salta():
    regla = buscar_ataque("azure.execution.vm-run-command").regla
    evento = {"OperationNameValue": "Microsoft.Compute/virtualMachines/runCommands/write",
              "ActivityStatusValue": "Success"}
    assert eventos_detectados(a_sql(regla), [evento])


@pytest.mark.parametrize("linea", [
    "   --data-urlencode 'client_secret=aB~8Q.x_y-z'  \\\\",
    "\t--password aB~8Q.x_y-z",
])
def test_no_se_publican_las_contrasenas(linea):
    tapada = modulo_ataque.tapar_secretos(linea)
    assert "aB~8Q" not in tapada and "[contraseña oculta]" in tapada


def test_la_limpieza_queda_fuera_de_la_ventana():
    """Quitar la credencial deja la misma operación 60 s después del ataque."""
    ataque = buscar_ataque("entra-id.persistence.backdoor-application")
    consulta = ev.consulta_rastro(ataque, "2027-01-01T10:00:00Z", "2027-01-01T10:00:05Z")
    assert "datetime(2027-01-01T10:00:35+00:00)" in consulta


def test_renueva_el_token_caducado(monkeypatch):
    azure, intentos = Azure("suscripcion"), []
    azure._tokens["r"] = "viejo"

    def enviar(*_):
        intentos.append(azure._tokens.get("r"))
        if len(intentos) == 1:
            raise ErrorAzure(401, "caducado")
        return {"ok": True}

    monkeypatch.setattr(azure, "_enviar", enviar)
    assert azure._pedir("GET", "u", "r") == {"ok": True}
    assert intentos == ["viejo", None]


def test_resistencia_cuenta_la_variante_que_se_escapa():
    variante = como_ataque(ATAQUE, ATAQUE.variantes[0])
    casos = [{"id": "original", "nombre": "a", "ataque": ATAQUE, "ejecucion": EJECUCION},
             {"id": "rebajar", "nombre": "b", "ataque": variante, "ejecucion": EJECUCION}]
    horas = iter([0, 10_000])
    azure = AzureFalso([RASTRO, [alerta(CORR)], RASTRO, []])
    r = ev.resistencia(azure, ATAQUE, casos, reloj=lambda: next(horas), dormir=lambda _: None)
    assert r["resistencia"] == 0.5 and "50%" in ev.resumen_resistencia_markdown(r)


def test_resistencia_reutiliza_un_original_sin_consultarlo():
    """El original resuelto no llega a Azure; solo se consulta la variante."""
    variante = como_ataque(ATAQUE, ATAQUE.variantes[0])
    casos = [{"id": "original", "nombre": "a", "ejecucion": {"inicio": EJECUCION["inicio"]},
              "resuelto": {"inicio": EJECUCION["inicio"], "veredicto": ev.DETECTADO,
                           "retraso_alerta_s": 600}},
             {"id": "rebajar", "nombre": "b", "ataque": variante, "ejecucion": EJECUCION}]
    azure = AzureFalso([RASTRO, [alerta(CORR)]])  # una sola ronda: solo la variante
    r = ev.resistencia(azure, ATAQUE, casos, dormir=lambda _: None)
    assert r["resistencia"] == 1.0 and r["casos"][0]["retraso_alerta_s"] == 600


def test_un_detectado_caduca_si_cambia_la_regla():
    prueba = {"veredicto": ev.DETECTADO, "huella_regla": "a"}
    escapa = {"huella_regla": "a", "casos": [{"veredicto": ev.NO_DETECTADO}]}
    assert pub.estado("a", [prueba], None) == ev.DETECTADO
    assert pub.estado("a", [prueba], escapa) == pub.HUECO
    assert pub.estado("b", [prueba], None) == pub.CAMBIADA
    assert pub.estado("a", [], None) == pub.SIN_PROBAR


def test_la_resistencia_da_por_probado_el_original_con_la_regla_de_hoy():
    """Tras endurecer una regla, la resistencia basta: no hace falta repetir la prueba suelta."""
    vieja = {"veredicto": ev.DETECTADO, "huella_regla": "vieja"}
    medida = {"huella_regla": "nueva", "casos": [
        {"id": "original", "veredicto": ev.DETECTADO},
        {"id": "variante", "veredicto": ev.DETECTADO}]}
    assert pub.estado("nueva", [vieja], medida) == ev.DETECTADO
    hueco = {"huella_regla": "nueva", "casos": [
        {"id": "original", "veredicto": ev.DETECTADO},
        {"id": "variante", "veredicto": ev.NO_DETECTADO}]}
    assert pub.estado("nueva", [vieja], hueco) == pub.HUECO


def test_archivar_no_publica_campos_desconocidos(tmp_path):
    archivo = pub.archivar({"ataque": ATAQUE.id, "inicio": EJECUCION["inicio"],
                            "suscripcion": "secreta"}, ATAQUE.regla, tmp_path)
    assert "secreta" not in archivo.read_text() and "huella_regla" in archivo.read_text()


def test_lo_publicado_coincide_con_los_resultados(tmp_path):
    """Como con el KQL: si alguien edita el panel a mano, la puerta lo rechaza."""
    for archivo in pub.publicar(tmp_path):
        assert archivo.read_text() == (pub.RAIZ / "docs" / archivo.name).read_text()


def _evento(op, estado="Success"):
    return {"OperationNameValue": op, "ActivityStatusValue": estado}


def test_la_regla_de_disco_caza_la_instantanea():
    """La variante exporta una instantánea; tras endurecerla, la regla la ve."""
    sql = a_sql(buscar_ataque("azure.exfiltration.disk-export").regla)
    caza = _evento("MICROSOFT.COMPUTE/SNAPSHOTS/BEGINGETACCESS/ACTION")
    disco = _evento("MICROSOFT.COMPUTE/DISKS/BEGINGETACCESS/ACTION")
    assert eventos_detectados(sql, [caza]) == [caza]
    assert eventos_detectados(sql, [disco]) == [disco]  # sigue cazando el original
    assert eventos_detectados(sql, [_evento("MICROSOFT.COMPUTE/SNAPSHOTS/READ")]) == []


def test_la_regla_de_almacenamiento_caza_el_sas_de_cuenta():
    sql = a_sql(buscar_ataque("azure.exfiltration.storage-sas-export").regla)
    sas = _evento("MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTACCOUNTSAS/ACTION")
    claves = _evento("MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION")
    assert eventos_detectados(sql, [sas]) == [sas]
    assert eventos_detectados(sql, [claves]) == [claves]
    assert eventos_detectados(sql, [_evento("MICROSOFT.STORAGE/STORAGEACCOUNTS/READ")]) == []
