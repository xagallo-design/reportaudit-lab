import hashlib
import sqlite3
from unittest.mock import patch

import pytest
import yaml

from app import reporte_auditoria as ra


def test_cargar_configuracion(tmp_path):
    archivo = tmp_path / "config.yaml"
    archivo.write_text("servicio:\n  puerto: 8080\n")
    config = ra.cargar_configuracion(archivo)
    assert config["servicio"]["puerto"] == 8080


def test_yaml_inseguro_rechazado(tmp_path):
    archivo = tmp_path / "inseguro.yaml"
    archivo.write_text("!!python/tuple [1, 2]")
    with pytest.raises(yaml.YAMLError):
        ra.cargar_configuracion(archivo)


@pytest.fixture
def base_datos(tmp_path):
    ruta = tmp_path / "reportes.db"
    with sqlite3.connect(ruta) as conexion:
        conexion.execute(
            "CREATE TABLE reportes "
            "(id INTEGER, cliente TEXT, monto REAL)"
        )
        conexion.executemany(
            "INSERT INTO reportes VALUES (?, ?, ?)",
            [
                (1, "acme_corp", 1500.0),
                (2, "acme_corp", 2300.0),
                (5, "o'brien_ltd", 700.0),
            ],
        )
    return str(ruta)


def test_cliente_normal(base_datos):
    assert len(
        ra.buscar_reportes_cliente("acme_corp", base_datos)
    ) == 2


def test_cliente_apostrofo(base_datos):
    assert len(
        ra.buscar_reportes_cliente("o'brien_ltd", base_datos)
    ) == 1


def test_inyeccion_sql(base_datos):
    assert ra.buscar_reportes_cliente(
        "' OR '1'='1", base_datos
    ) == []


def test_convertir_archivo_valido():
    with patch.object(ra.subprocess, "run") as ejecutar:
        assert ra.convertir_a_pdf("informe.html") == "informe.html.pdf"
        ejecutar.assert_called_once_with(
            ["wkhtmltopdf", "informe.html", "informe.html.pdf"],
            check=False,
        )


@pytest.mark.parametrize(
    "archivo",
    [
        "informe final.html",
        "../informe.html",
        "-informe.html",
        "informe.txt",
        "informe.html;echo prueba",
    ],
)
def test_archivo_invalido(archivo):
    with patch.object(ra.subprocess, "run") as ejecutar:
        with pytest.raises(ValueError):
            ra.convertir_a_pdf(archivo)
        ejecutar.assert_not_called()


def test_convertidor_no_instalado(capsys):
    with patch.object(
        ra.subprocess, "run", side_effect=FileNotFoundError
    ):
        assert ra.convertir_a_pdf("informe.html") == "informe.html.pdf"
    assert "no está instalado" in capsys.readouterr().out


def test_hash_password():
    password = "password-de-prueba"
    resultado = ra.hash_password_legacy(password)
    sal, derivado = resultado.split(":")

    assert len(bytes.fromhex(sal)) == 16
    assert len(bytes.fromhex(derivado)) == 32

    esperado = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(sal),
        600_000,
    )
    assert derivado == esperado.hex()
    assert resultado != ra.hash_password_legacy(password)


@pytest.mark.parametrize("clave", ["", "valor-ficticio-de-prueba"])
def test_notificacion_sin_secretos(monkeypatch, capsys, clave):
    monkeypatch.setattr(ra, "NOTIFICATION_API_KEY", clave)

    assert ra.notificar_cliente(
        "cliente@example.com", "Reporte disponible"
    ) is True

    salida = capsys.readouterr().out
    assert "clave configurada" in salida
    assert ("sí" if clave else "no") in salida

    if clave:
        assert clave not in salida
