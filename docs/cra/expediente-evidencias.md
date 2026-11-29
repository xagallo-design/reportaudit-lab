# Expediente de evidencias — ReportAudit 1.0.0

- Repositorio: https://github.com/xagallo-design/reportaudit-lab
- Versión: v1.0.0
- Fecha: 2026-11-29
- Responsable: Xavier Gallo

> Índice de evidencias frente a la Cyber Resilience Act (Reglamento (UE) 2024/2847).
> No es una declaración de conformidad: indica qué está demostrado y cómo comprobarlo.

| # | Requisito | Referencia | Evidencia en ReportAudit | Enlace | Cómo lo verifica un tercero |
|---|---|---|---|---|---|
| 1 | Sin vulnerabilidades explotables conocidas al publicar | Anexo I, Parte I, 2.a | Evidencias SAST y SCA, Grype y Trivy después de la corrección y VEX. Evidencia parcial, no garantía de ausencia de vulnerabilidades | https://github.com/xagallo-design/reportaudit-lab/actions | Revisar los cuatro jobs de seguridad y los informes de docs/evidencias |
| 2 | Configuración segura por defecto | Anexo I, Parte I, 2.b | Consultas parametrizadas, YAML seguro, secretos fuera del código y depurador desactivado | https://github.com/xagallo-design/reportaudit-lab/pull/20 | Revisar Files changed y las pruebas de regresión |
| 3 | Protección frente a accesos no autorizados | Anexo I, Parte I, 2.d | Variables de entorno, regla Gitleaks y push protection. Evidencia parcial | https://github.com/xagallo-design/reportaudit-lab/pull/23 | Ejecutar Gitleaks y comprobar la configuración de seguridad |
| 4 | Identificar y documentar los componentes | Anexo I, Parte II, 1 | SBOM CycloneDX atestado en v1.0.0 | https://github.com/xagallo-design/reportaudit-lab/releases/tag/v1.0.0 | Descargar el SBOM y verificar su atestación |
| 5 | Corregir vulnerabilidades sin demora | Anexo I, Parte II, 2 | Dependabot activo, dependencias actualizadas y puerta SCA obligatoria | https://github.com/xagallo-design/reportaudit-lab/pull/21 | Revisar Dependabot y la protección de main |
| 6 | Pruebas y revisiones periódicas | Anexo I, Parte II, 3 | Pipeline en cada PR y Scorecard semanal. Puntuación inicial 7/10 | https://github.com/xagallo-design/reportaudit-lab/actions/runs/46233100793 | Revisar el workflow y consultar Scorecard Viewer |
| 7 | Información sobre vulnerabilidades corregidas | Anexo I, Parte II, 4 | Simulacro GHSA-3jmh-qxv7-332c, CWE-89, CVSS 7.5. Borrador privado, sin CVE | https://github.com/xagallo-design/reportaudit-lab/security/advisories/GHSA-3jmh-qxv7-332c | Un colaborador autorizado comprueba el borrador. No es un aviso público |
| 8 | Política de divulgación coordinada | Anexo I, Parte II, 5 | SECURITY.md y canal privado habilitado | https://github.com/xagallo-design/reportaudit-lab/security/policy | Leer la política y comprobar Report a vulnerability |
| 9 | Dirección de contacto para vulnerabilidades | Anexo I, Parte II, 6 | Formulario privado de GitHub | https://github.com/xagallo-design/reportaudit-lab/security/advisories/new | Comprobar el acceso al formulario con una cuenta autorizada |
| 10 | Distribución segura de actualizaciones | Anexo I, Parte II, 7 | Release con SHA256SUMS y atestaciones Sigstore verificadas | https://github.com/xagallo-design/reportaudit-lab/releases/tag/v1.0.0 | Ejecutar sha256sum -c SHA256SUMS y gh attestation verify |
| 11 | Período de soporte declarado | Art. 13.8 | Soporte declarado para 1.x hasta 2031-10-31 | https://github.com/xagallo-design/reportaudit-lab/blob/main/SECURITY.md | Leer Supported versions |
| 12 | Trazabilidad de cambios | Buena práctica | Issues, PR revisados, milestone y cuatro checks obligatorios | https://github.com/xagallo-design/reportaudit-lab/milestones | Revisar Issues, aprobaciones y protección de main |

## Evidencias complementarias

- Prueba negativa SCA: https://github.com/xagallo-design/reportaudit-lab/pull/25
- Corrección de la configuración SCA: https://github.com/xagallo-design/reportaudit-lab/pull/26
- Pipeline de seguridad: https://github.com/xagallo-design/reportaudit-lab/actions/runs/46231385876
- Política de seguridad: https://github.com/xagallo-design/reportaudit-lab/pull/27
- Generación de la release: https://github.com/xagallo-design/reportaudit-lab/actions/runs/46232736034
- Scorecard: https://scorecard.dev/viewer/?uri=github.com/xagallo-design/reportaudit-lab

## Limitaciones y riesgos pendientes

- La ausencia de alertas en una herramienta no demuestra la ausencia de vulnerabilidades.
- Queda pendiente acreditar el carácter ficticio o la revocación de las credenciales históricas.
- Scorecard no pudo evaluar Branch-Protection por las limitaciones de su token.
- Las dependencias de los workflows todavía no están fijadas mediante hashes.
- El aviso GHSA es un simulacro privado y no una divulgación pública.
- La política declara un período de soporte; no demuestra por sí sola su cumplimiento futuro.

## Lo que este expediente todavía no incluye

La evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE.
