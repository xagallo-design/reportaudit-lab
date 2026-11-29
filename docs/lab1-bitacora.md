# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Xavier Gallo
- **Repositorio:** https://github.com/xagallo-design/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04 (WSL sobre Windows), Python 3.12.3, entorno virtual `venv`.

> Bitácora elaborada a partir de las evidencias conservadas durante el laboratorio (29/11/2026).

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

Reconstrucción de la revisión del código inicial `app/reporte_auditoria.py` del ZIP entregado. La numeración H1–H6 de esta bitácora sigue la plantilla original.

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 41–42 | Inyección SQL (CWE-89) | `nombre_cliente`, parámetro HTTP `cliente` | `cursor.execute(query)` con concatenación |
| 2 | `convertir_a_pdf` | 50–51 | Inyección de comandos (CWE-78) | `nombre_archivo`, parámetro HTTP `archivo` | `os.system(comando)` |
| 3 | `cargar_configuracion` | 33 | Deserialización YAML insegura (CWE-502) | Contenido del archivo de configuración | `yaml.load(f, Loader=yaml.Loader)` |
| 4 | `hash_password_legacy` | 57 | Hash de contraseña débil (CWE-328) | `password` | `hashlib.md5` sin sal |
| 5 | Constantes del módulo y `notificar_cliente` | 21–22, 62 | Credenciales incrustadas (CWE-798) y registro parcial de clave (CWE-532) | `NOTIFICATION_API_KEY`, `SMTP_PASSWORD` | Código fuente, historial Git y salida de registro |

**Impacto en el negocio:**

1. La inyección SQL puede permitir consultar reportes de otros clientes, comprometiendo la confidencialidad de datos de auditoría.
2. La inyección de comandos puede permitir ejecutar operaciones con los permisos del servicio, comprometiendo archivos y disponibilidad.
3. Un YAML manipulado puede provocar ejecución de código si un atacante controla la configuración.
4. MD5 sin sal facilita ataques de recuperación de contraseñas y compromete cuentas de clientes.
5. Las credenciales expuestas pueden permitir usos no autorizados de servicios de notificación o correo; retirar los valores del código no elimina las copias del historial. Los valores se consideran comprometidos y deben rotarse por sus proveedores. La rotación no está acreditada.

**Comprobación inicial:** las capturas del Word (p. 1) muestran el servicio en `127.0.0.1:8087` y dos reportes para `acme_corp`. El código inicial permite explicar el fallo con apóstrofos y la inyección SQL; no se conserva en ese Word una captura inicial del error HTTP 500.

---

## Matriz de detección (se completa a lo largo del laboratorio)

✓ = detectado; ✗ = no detectado; — = sin registro de detección; n/a = fuera del alcance.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | — | — | — | ✓ `py/sql-injection` | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | — | — | — | ✓ `py/command-line-injection` | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | — | — | — | ✗ | ✓ carga YAML insegura | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | — | — | — | ✓ `py/weak-sensitive-data-hashing` | ✓ MD5 (dos hallazgos) | n/a |
| H5 Clave de API escrita en el código | ✓ | — | — | — | ✗ literal; ✓ exposición parcial en log (`py/clear-text-logging-sensitive-data`) | ✗ | No reportada |
| H6 Contraseña SMTP escrita en el código | ✓ | — | — | — | ✗ | ✗ | No reportada |

**Evidencias:** Word pp. 4–6: CodeQL detectó cuatro alertas (comandos, crítica, línea 51; hash, alta, línea 57; SQL, alta, línea 42; registro de información sensible, alta, línea 62). Semgrep ejecutó 187 reglas sobre un archivo y obtuvo tres hallazgos bloqueantes. La captura de la p. 2 muestra un diagnóstico de importación de YAML de Pylance, no una regla de seguridad de SonarQube; por ello no se usa como prueba de detección SAST. Trivy activó el escáner de secretos, pero no reportó las credenciales; el símbolo `-` en la fila de requirements significa no escaneado para ese tipo de hallazgo, no cero secretos en todo el proyecto.

**Conclusión de la matriz** (Parte K): ninguna herramienta documentada detectó todos los problemas. SAST, revisión manual, SCA y detección de secretos cubren riesgos distintos; sus resultados deben combinarse y verificarse. La ausencia de una alerta no demuestra ausencia de vulnerabilidad.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2: Flask 3.0.0 y PyYAML 6.0.3 |
| Componentes Python en el SBOM | 9 inicialmente: Flask, PyYAML, Blinker, Click, Colorama (condicional Windows), ItsDangerous, Jinja2, MarkupSafe y Werkzeug |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 acciones de GitHub: `actions/checkout@v6`, `SonarSource/sonarqube-scan-action@v7`, `github/codeql-action/init@v4` y `github/codeql-action/analyze@v4`, procedentes del workflow. Total inicial: 13 componentes. El escaneo posterior también informó 13 paquetes; 13 paquetes en el escaneo posterior. |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX JSON; `specVersion`: consultar el campo del SBOM generado. |

El iceberg: solo dos dependencias se declaran directamente, pero el SBOM inicial contiene siete paquetes Python adicionales. De las 13 vulnerabilidades iniciales, 12 (92,31 %) corresponden a dependencias transitivas. Herramientas utilizadas: Syft 1.52.0, Grype 0.119.0 y Trivy 0.74.0. Se conservaron las versiones para comparar los escaneos.

Evidencias: [SBOM inicial](evidencias/sbom.cyclonedx.json) y [SBOM posterior](evidencias/sbom-despues.cyclonedx.json).

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| Werkzeug | 3.0.1 | Transitiva, Flask | CVE-2024-34069 / GHSA-2g68-c3qc-8985 | Alta | 3.0.3 | Depurador interactivo desactivado (`debug=False`); no afectado en la configuración documentada | Actualizar y VEX |
| Werkzeug | 3.0.1 | Transitiva, Flask | CVE-2024-49767 / GHSA-q34m-jh98-gwm2 | Media | 3.0.6 | Agotamiento de recursos multipart; no se observó procesamiento de formularios | Actualizar |
| Werkzeug | 3.0.1 | Transitiva, Flask | CVE-2024-49766 / GHSA-f9vj-2wh5-fj8j | Media | 3.0.6 | Validación de rutas UNC; entorno Linux/Python 3.12 | Actualizar |
| Jinja2 | 3.1.2 | Transitiva, Flask | CVE-2024-22195 / GHSA-h5c8-rqwp-cp95 | Media | 3.1.3 | Inyección en `xmlattr`; no se observó uso de plantillas | Actualizar |
| Jinja2 | 3.1.2 | Transitiva, Flask | CVE-2024-34064 / GHSA-h75v-3vvj-5mfj | Media | 3.1.4 | XSS mediante `xmlattr`; no se observó ese filtro | Actualizar |
| Werkzeug | 3.0.1 | Transitiva, Flask | CVE-2025-66221 / GHSA-hgf8-39gv-g3f2 | Media | 3.1.4 | Denegación de servicio con dispositivos Windows; entorno Linux | Actualizar |
| Werkzeug | 3.0.1 | Transitiva, Flask | CVE-2026-21860 / GHSA-29vq-49wr-vm6x | Media | 3.1.6 | Nombres de dispositivos Windows con extensiones; entorno Linux | Actualizar |
| Jinja2 | 3.1.2 | Transitiva, Flask | CVE-2024-56326 / GHSA-q2x7-8rv6-6q7h | Media | 3.1.5 | Escape de sandbox; no se observó ejecución de plantillas no confiables | Actualizar |
| Werkzeug | 3.0.1 | Transitiva, Flask | CVE-2026-27199 / GHSA-87hc-h4r5-73f7 | Media | 3.1.5 | Rutas anidadas y dispositivos Windows; entorno Linux | Actualizar |
| Jinja2 | 3.1.2 | Transitiva, Flask | CVE-2025-27516 / GHSA-cpwx-vrp4-4pq7 | Media | 3.1.6 | Escape de sandbox mediante `attr`; no se observó sandbox | Actualizar |
| Werkzeug | 3.0.1 | Transitiva, Flask | CVE-2026-102598 / GHSA-g6x2-hccm-hh4m | Media | 3.1.9 | Dispositivos Windows y flujos NTFS; entorno Linux | Actualizar |
| Jinja2 | 3.1.2 | Transitiva, Flask | CVE-2024-56201 / GHSA-gmj6-6f8f-6699 | Media | 3.1.5 | Compilación de plantillas con nombre malicioso; no se observó compilación externa | Actualizar |
| Flask | 3.0.0 | Directa | CVE-2026-27205 / GHSA-68rp-wp8r-4726 | Baja | 3.1.3 | Cabecera `Vary: Cookie` ausente en determinadas condiciones; no se observó uso de sesiones | Actualizar |

La aplicabilidad se limita a la configuración y código revisados; no constituye prueba de inexplotabilidad general. Resultado inicial: 0 críticas, 1 alta, 11 medias y 1 baja. Todas tenían una versión corregida disponible. Véase [triage](evidencias/triage-advisories.txt), [Grype antes](evidencias/grype-antes.txt) y [Trivy antes](evidencias/trivy-antes.txt).

**Comparación con Dependabot** (Parte H): inicialmente la API devolvió `[]` pese a que las alertas y actualizaciones automáticas estaban habilitadas y el grafo reconocía nueve paquetes Python y cuatro acciones. La agrupación Python se configuró en `.github/dependabot.yml` mediante `parches-de-seguridad`; el ajuste global no se verificó. Posteriormente Dependabot detectó las mismas 13 vulnerabilidades (7 Werkzeug, 5 Jinja2, 1 Flask) y generó la [PR #21](https://github.com/xagallo-design/reportaudit-lab/pull/21). La discrepancia inicial fue temporal. La alerta #3, CVE-2024-34069, era la de mayor severidad. Tras fusionar la PR y actualizar el grafo, las 13 alertas pasaron a `fixed` automáticamente. Evidencias: [consulta inicial](evidencias/paso25/dependabot-alerts.json), [antes del parche](evidencias/paso25/dependabot-alerts-antes-parche.json), [PR agrupada](evidencias/paso25/dependabot-pr21.json) y [después del parche](evidencias/paso25/dependabot-alerts-despues-parche.json).

**Documento VEX:** [reportaudit.openvex.json](evidencias/reportaudit.openvex.json). Para CVE-2024-34069 en Werkzeug 3.0.1 se documentó `not_affected` con justificación `vulnerable_code_not_in_execute_path`: el depurador interactivo está desactivado en `app/servicio.py` mediante `debug=False`. Escuchar en localhost no basta por sí solo. La evaluación se limita a ReportAudit en esa configuración; el paquete se actualizó igualmente. Se verificó la sintaxis JSON, no la conformidad completa con un esquema.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 bloqueantes | 0 bloqueantes; Passed |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 | 0 abiertas, 4 fixed |
| Vulnerabilidades en SonarQube Cloud (rama main) | — | 1 hallazgo de seguridad alto |
| Security Hotspots por revisar en SonarQube Cloud | — | 0 hotspots, rating A |
| Vulnerabilidades de Grype sobre el SBOM | 13 | 0 |
| Alertas abiertas de Dependabot | 13 (tras actualización inicial del grafo) | 0 abiertas, 13 fixed |

La captura del Word (pp. 6–7) muestra Quality Gate Passed, un issue de seguridad alto, rating de seguridad D, cinco issues de seguridad cerrados en los últimos 30 días y cero hotspots. No se afirma que SonarQube tenga cero vulnerabilidades hasta revisar el issue restante. Los recuentos de herramientas distintas no deben sumarse como vulnerabilidades únicas.

**Corrección del código (Issue #5, PR #20)**

[PR #20](https://github.com/xagallo-design/reportaudit-lab/pull/20), fusionada el 29/11/2026, commit de merge `22d9f6d`.

| Hallazgo | Corrección |
|---|---|
| H1 | Consulta parametrizada con `?` y tupla de parámetros |
| H2 | Validación del nombre HTML y `subprocess.run` con lista de argumentos, sin shell |
| H3 | `yaml.safe_load` |
| H4 | PBKDF2-HMAC-SHA256, 600 000 iteraciones y sal aleatoria de 16 bytes |
| H5 | Variable de entorno `REPORTAUDIT_NOTIFICATION_API_KEY`; log sin caracteres de la clave |
| H6 | Variable de entorno `REPORTAUDIT_SMTP_PASSWORD` |

Pruebas funcionales posteriores en `127.0.0.1:8080`:

| Prueba | Resultado |
|---|---|
| `/reportes?cliente=acme_corp` | HTTP 200, 2 reportes |
| Cliente `o'brien_ltd` | HTTP 200, 1 reporte |
| Entrada de prueba de inyección SQL | HTTP 200, 0 reportes |
| `/convertir?archivo=informe.html` | HTTP 200; no demuestra que se haya generado físicamente un PDF |
| `/convertir?archivo=informe%20final.html` | HTTP 400 |

Se añadieron 15 pruebas de regresión con pytest y pytest-cov y se integró el informe XML de cobertura en CI. Cobertura local de `app/reporte_auditoria.py`: 100 %; cobertura global local redondeada: 63 %. La PR inicialmente no superó el umbral de cobertura de código nuevo; se añadieron pruebas sin rebajar el Quality Gate. Finalmente los cuatro checks de la PR pasaron y CodeQL cerró sus cuatro alertas.

**Corrección de dependencias (Issue #6, PR #21)**

La [PR #21](https://github.com/xagallo-design/reportaudit-lab/pull/21) modificó `requirements.in` y `requirements.txt`, manteniendo coherencia entre manifiesto y lockfile. Se fusionó el 29/11/2026, commit `7d005ce`. Issue #6 cerrado.

| Paquete | Antes | Después |
|---|---|---|
| Flask | 3.0.0 | 3.1.3 |
| Jinja2 | 3.1.2 | 3.1.6 |
| Werkzeug | 3.0.1 | 3.1.9 |
| Blinker | 1.7.0 | 1.9.0 |
| ItsDangerous | 2.1.2 | 2.2.0 |

Colorama condicional Windows desapareció del lockfile; no se verificó la reproducibilidad en Windows. `pip check`: No broken requirements found. Las 15 pruebas pasaron en 0,53 s tras instalar las nuevas versiones. Semgrep Passed. Grype: `No vulnerabilities found`; Trivy: 0 vulnerabilidades en requirements.txt. [Grype después](evidencias/grype-despues.txt) y [Trivy después](evidencias/trivy-despues.txt).

La PR de código no cerró las alertas de Dependabot porque estas dependen de versiones de componentes, no de la corrección del código propio. La PR de dependencias tampoco corrige por sí misma las inyecciones, el hash débil ni las credenciales incrustadas. SAST y SCA son controles complementarios.

---

## Preguntas de comprobación (Sección 7 de la guía)

1. En Windows utilizo VS Code y el navegador. En Ubuntu tengo el proyecto, Python, el entorno virtual y las herramientas de análisis. En GitHub están el repositorio remoto, los Pull Requests y el pipeline. Trabajo en Ubuntu porque así utilizo un entorno Linux similar al de GitHub Actions.

2. Una dependencia directa es la que necesito instalar para mi aplicación, como Flask. Una transitiva es la que necesita esa dependencia para funcionar, como Werkzeug. En mi SBOM inicial aparece Werkzeug 3.0.1 y en requirements.txt se indica # via flask.

3. El source es el origen del dato y el sink es el punto donde se utiliza de forma potencialmente peligrosa. En mi aplicación, el parámetro cliente entra por servicio.py, pasa a buscar_reportes_cliente en reporte_auditoria.py y termina en cursor.execute().

4. El apóstrofo de o'brien_ltd rompía las comillas de la consulta SQL original. Esto indicaba que el dato introducido podía alterar la consulta. Al parametrizarla, obtuve un reporte para ese cliente y cero registros con la entrada de prueba de inyección.

5. Semgrep permite detectar y bloquear problemas antes de hacer el commit, sin esperar a GitHub Actions. No basta por sí solo porque el hook se puede omitir y sus reglas no cubren todos los problemas. Por eso también utilizo los análisis del pipeline.

6. No tiene por qué ser un error. Cada herramienta utiliza reglas y técnicas diferentes. En mi matriz, CodeQL detectó cuatro alertas, entre ellas las inyecciones SQL y de comandos, mientras que Semgrep señaló problemas de YAML y MD5. Trivy detectó 13 vulnerabilidades de dependencias. SonarQube también analiza el código con sus propias reglas. Utilizarlas juntas permite cubrir más problemas.

7. La PR #20 modificó el código de la aplicación y cerró las cuatro alertas de CodeQL, pero no cambió las versiones vulnerables de las librerías. La PR #21 actualizó esas librerías y cerró las 13 alertas de Dependabot. Son dos tipos de problemas distintos: SAST y SCA.

8. Aunque elimine una contraseña del código, puede seguir apareciendo en los commits anteriores. Para solucionar el problema hay que revocar o rotar esa credencial y guardar la nueva fuera del código, por ejemplo mediante variables de entorno.

9. VEX permite justificar por qué una vulnerabilidad no afecta a mi aplicación, en lugar de limitarme a ignorarla. En mi caso declaré CVE-2024-34069 como not_affected porque el depurador de Werkzeug estaba desactivado con debug=False. De todas formas, actualicé Werkzeug de 3.0.1 a 3.1.9.

10. El instalador compara la huella SHA-256 del archivo descargado con la publicada. Así comprobé la integridad de Syft, Grype y Trivy. Esto no garantiza que el archivo original sea seguro si el proveedor ha sido comprometido, como ocurrió en el caso de Trivy explicado en la guía.

11. Aunque las credenciales ya no estén en el código actual, Git conserva los commits anteriores. Por eso un análisis del historial puede encontrarlas. Lo que impide que se sigan utilizando es revocarlas o rotarlas.

12. Al principio tenía 13 vulnerabilidades en las dependencias, por lo que exigir pip-audit habría bloqueado las PR necesarias para corregirlas. La idea de ratchet es mejorar primero la seguridad y después establecer controles que impidan volver al estado anterior. Tras la PR #21, Grype pasó de 13 vulnerabilidades a cero.

13. Dependabot avisa cuando encuentra dependencias vulnerables y puede proponer actualizaciones. El check obligatorio de pip-audit analiza las dependencias de una PR e impide fusionarla si incumple el criterio de seguridad configurado.

14. gh attestation verify permite comprobar que el archivo reportaudit-1.0.0.tar.gz tiene una atestación válida vinculada al repositorio y al proceso de construcción esperado. SHA256SUMS comprueba que el contenido coincide con la huella, pero no acredita por sí solo su procedencia. Ninguno de los dos demuestra que el programa esté libre de vulnerabilidades.

15. Un Issue público podría dar a conocer una vulnerabilidad antes de que exista una solución. El canal privado permite comunicarla y corregirla de forma coordinada. SECURITY.md indica cómo comunicar los problemas y qué versiones tienen soporte.

16. Un cero en Maintained no significa necesariamente que el código sea inseguro. ReportAudit es un repositorio académico reciente y tiene poco historial de mantenimiento. Hay que entender qué mide cada indicador antes de sacar conclusiones.

17. En mi repositorio ya tengo los SBOM, los informes de análisis antes y después, el VEX, las PR de corrección y las pruebas del pipeline. Estas evidencias permiten demostrar parte del trabajo de seguridad. Un expediente completo de conformidad requiere además documentación técnica, evaluación de riesgos y declaración UE de conformidad. La comparación concreta con B5 depende de lo que se recogió en esa respuesta.
## O. Detección de secretos con Gitleaks

Instalé Gitleaks 8.30.1 verificando previamente su huella SHA-256.

| Análisis | Resultado |
|---|---|
| Directorio app | 0 hallazgos |
| Historial Git con reglas predeterminadas | 1 hallazgo |
| Historial con regla personalizada | 2 hallazgos |
| Historial después del baseline | 0 hallazgos no excluidos |

La regla personalizada detectó las credenciales históricas NOTIFICATION_API_KEY y SMTP_PASSWORD. Guardé los resultados redactados en docs/evidencias/gitleaks-historial.json.

La PR #23 incorporó la regla y el baseline. El baseline evita repetir alertas históricas, pero no sustituye la revocación de credenciales reales.

## P. Puertas de seguridad SCA y secretos

La PR #24 incorporó pip-audit y Gitleaks al pipeline.

En la PR de prueba #25 intenté utilizar Werkzeug 3.0.1, pero resultó incompatible con Flask 3.1.3. Repetí la prueba con Werkzeug 3.1.0 y pip-audit detectó siete entradas correspondientes a cuatro identificadores PYSEC distintos.

El check SCA falló con código de salida 1 y los demás checks pasaron. Cerré la PR sin fusionarla.

La PR #26 eliminó el parámetro disable-pip, que no estaba reconocido por la acción utilizada.

Werkzeug permanece en la versión 3.1.9. La ejecución 46231385876 terminó correctamente con los cuatro jobs en verde.

Configuré main con una aprobación obligatoria y cuatro checks requeridos:

- SAST - SonarQube Cloud.
- SAST - CodeQL.
- SCA - pip-audit.
- Secretos - Gitleaks.

También comprobé que Secret scanning y Push protection estaban activos.

## Q. Política de seguridad y divulgación coordinada

La PR #27 publicó SECURITY.md, con soporte declarado para la versión 1.x hasta el 31 de octubre de 2031.

Activé Private vulnerability reporting y recibí un informe privado del compañero Xavo06.

| Campo | Resultado |
|---|---|
| Identificador | GHSA-3jmh-qxv7-332c |
| Vulnerabilidad | SQL injection en /reportes |
| CWE | CWE-89 |
| CVSS 3.1 | 7.5 (High) |
| Versiones afectadas | Anteriores a 1.0.0 |
| Versión corregida | 1.0.0 |
| Estado | Draft |
| CVE | No asignado |

El aviso permanece privado porque forma parte de un simulacro educativo.

## R. Release firmada y verificación

La PR #28 incorporó el workflow publicar-version.yml. La etiqueta v1.0.0 activó la ejecución 46232736034, que publicó cinco archivos:

- reportaudit-1.0.0.tar.gz
- reportaudit-sbom.cdx.json
- SHA256SUMS
- reportaudit-provenance.sigstore.json
- reportaudit-sbom.sigstore.json

Tuve que actualizar GitHub CLI de la versión 2.45.0 a la 2.106.0 porque la primera no reconocía el comando attestation.

| Comprobación | Resultado |
|---|---|
| SHA-256 del paquete | OK |
| SHA-256 del SBOM | OK |
| Procedencia SLSA | Verification succeeded, exit 0 |
| SBOM atestado | Verification succeeded, exit 0 |
| Archivo alterado | HTTP 404, exit 1 |

La huella del archivo original era:

b6c9517548dca57d0c4233ab50367709acb28ad8415f10632b91949bdf81ae36

La huella del archivo alterado era:

8f1ab3f7ae35c39a69409eac7130f3864ed88b461ab9dcca73c5ddf9116cb5a9

El archivo manipulado no tenía una atestación asociada a su nueva huella, por lo que no superó la verificación.

## S. Madurez de la cadena de suministro (OpenSSF Scorecard)

La PR #29 incorporó Scorecard. La primera ejecución, 46233100793, terminó correctamente y obtuvo una puntuación global de 7/10.

| Check | Puntuación | Explicación |
|---|---:|---|
| Dependency-Update-Tool | 10 | Dependabot detectado |
| Binary-Artifacts | 10 | No se detectaron binarios en el repositorio |
| Dangerous-Workflow | 10 | No se detectaron patrones peligrosos |
| Token-Permissions | 10 | Permisos mínimos |
| Security-Policy | 10 | SECURITY.md detectado |
| Vulnerabilities | 10 | Sin vulnerabilidades detectadas por Scorecard |
| Code-Review | 9 | 12 de 13 cambios aprobados |
| SAST | 9 | 25 de 27 commits analizados |
| CI-Tests | 9 | 12 de 13 PR comprobados |
| Signed-Releases | 8 | Firma detectada, con advertencia de procedencia |
| Maintained | 0 | Repositorio creado hace menos de 90 días |
| Pinned-Dependencies | 0 | Dependencias no fijadas por hash |
| CII-Best-Practices | 0 | Sin insignia OpenSSF |
| License | 0 | Sin archivo de licencia detectado |
| Fuzzing | 0 | Sin integración de fuzzing |
| Contributors | 0 | Sin contribuciones de distintas organizaciones |
| Packaging | -1 | Workflow de publicación de paquetes no detectado |
| Branch-Protection | -1 | Limitaciones del token de Scorecard |

La falta de puntuación de Branch-Protection no significa que main esté desprotegida. Comprobé directamente mediante la API los cuatro checks obligatorios y la aprobación requerida.

Aunque Signed-Releases muestra una advertencia, las verificaciones directas de las atestaciones SLSA y SBOM fueron satisfactorias.

## T. Expediente de evidencias CRA

Ver docs/cra/expediente-evidencias.md.

Durante este laboratorio he generado evidencias reales de auditoría, corrección de vulnerabilidades, inventario de componentes, revisión de cambios, detección de secretos, divulgación coordinada y distribución verificable de software.

Todavía faltan la evaluación formal de riesgos, la documentación técnica completa, la declaración UE de conformidad y el marcado CE.

La comparación concreta con mi respuesta B5 de la Práctica 2 debe completarse consultando aquella respuesta.
