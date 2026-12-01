# Justificación de umbrales de bloqueo y riesgos residuales · CenfoPay

> Este documento acompaña a `security/politica-umbrales.yml`. Cada número de la
> política debe tener aquí su razón. Se evalúa en el criterio 4 de la rúbrica del proyecto.

## 1. Contexto de riesgo de la aplicación
- Tipo de datos que maneja (ficticios en el curso, pero tratados como si fueran reales):
- Exposición (Internet / red interna / solo laboratorio):
- Marco de referencia aplicable (p. ej. PCI-DSS 6.2-6.3, Ley 8968, normativa SUGEF de TI):

## 2. Umbrales por herramienta
| Herramienta | Severidad | Umbral | Modo | Por qué este número (impacto, explotabilidad, ruido, costo de bloquear) |
|-------------|-----------|-------:|------|--------------------------------------------------------------------------|
| semgrep     | ERROR     | 0      |      |                                                                          |
| zap         | High      | 0      |      |                                                                          |
| zap         | Medium    |        |      |                                                                          |
| hadolint    | error     |        |      |                                                                          |
| trivy-so    | CRITICAL / HIGH |  |      |                                                                          |
| trivy-dependencias | CRITICAL / HIGH | |  |                                                                          |
| bandit      | HIGH      |        |      |                                                                          |
| gitleaks    | SECRETO   | 0      |      |                                                                          |
| endurecimiento | ALTA   |        |      |                                                                          |
| registros   | ALTA      | 0      |      |                                                                          |

***********************************************************

| semgrep     | ERROR     | 5      | bloquear | Límite de tolerancia: son los 5 hallazgos ERROR que había al iniciar. Se toleran las fallas heredadas, pero ningún cambio nuevo puede agregar otra. Baja a 0 en la semana 3, cuando se corrige el código |
| zap         | High      | 0      | bloquear | Una alerta High en la app encendida es explotable desde afuera; no se tolera ninguna |
| zap         | Medium    | 3      | bloquear | Límite de tolerancia: son las 3 alertas Medium que había al iniciar. Impacto moderado; se corrigen en la semana 3 |
| hadolint    | error     | 0      | bloquear | Un error en el Dockerfile depende solo de nosotros y es barato de corregir; no hay razón para tolerarlo |
| trivy-config | CRITICAL / HIGH | 0 / 0 | bloquear | Configuración insegura de la imagen (p. ej. correr como root); es configuración propia y se corrige sin depender de terceros |
| trivy-so    | CRITICAL / HIGH | 0 / 0 | bloquear (solo_con_correccion: true) | Solo detiene si existe un parche disponible que no aplicamos. Las fallas sin arreglo (p. ej. libexpat CVE-2026-115506) no bloquean: detener el cambio no reduce el riesgo; se documentan como riesgo residual |
| trivy-dependencias | CRITICAL / HIGH | sin umbral (`umbrales: {}`) | solo reporta (semana 2) | Las librerías viejas necesitan Python 3.9 y se actualizan en la semana 3. Bloquear hoy detendría todo sin poder corregirlo (p. ej. PyYAML CVE-2020-14343). Desde la semana 3 pasa a 0 |
| bandit      | HIGH      | 0      | pendiente (semana 3) | Aún comentado en la política; se activa con `semana.sh 3` |
| gitleaks    | SECRETO   | 0      | pendiente (semana 4) | Se activa con `semana.sh 4` |
| endurecimiento | ALTA   | 0      | bloquear | Asegura que se mantengan las protecciones END-01…END-12 (usuario no root, sin secretos, solo lectura). Una regresión aquí reabre riesgos ya cerrados |
| registros   | ALTA      | 0      | pendiente (semana 4) | Se activa con `semana.sh 4` |

## 3. Disparadores
| Evento | Qué corre | Por qué |
|--------|-----------|---------|
| pull_request a main | | |
| push a main | | |
| schedule semanal | | |
| workflow_dispatch | | |

## 4. Riesgos residuales (lo que queda abierto después de corregir)
| # | Riesgo | Origen (hallazgo/huella) | Por qué no se corrige ahora | Control compensatorio | Dueño | Revisión |
|---|--------|--------------------------|-----------------------------|-----------------------|-------|----------|
| 1 | INC-001 · Secretos de QA (token de integración y contraseña) en el historial de git | Gitleaks: cenfopay-token-integracion y cenfopay-password-variable-entorno · despliegue/credenciales-qa.env:2-3 @d9db9ff1 | El archivo se borró, pero sigue en el historial. Reescribir el historial rompe las copias de todo el equipo, y no sirve si el secreto ya se pudo copiar | Revocar y rotar ambos secretos (el valor viejo deja de servir); Gitleaks activo en la compuerta para bloquear nuevos secretos | Karina Montero | 2026-12-31 |
| 2 | INC-001 · SECRET_KEY y contraseña de BD como ENV en el Dockerfile (historial) | Gitleaks: cenfopay-flask-secret-key y cenfopay-password-variable-entorno · app/Dockerfile:22-23 @e8018c3e | Ya se quitaron del Dockerfile en la semana 2, pero quedan en el historial (mismo motivo que la fila 1) | Revocar y rotar; los valores nuevos se inyectan desde el entorno, nunca en la imagen (END-02) | Karina Montero | 2026-12-31 |
| 3 | INC-001 · SECRET_KEY y token de integración escritos en config.py | Gitleaks: cenfopay-flask-secret-key y cenfopay-token-integracion · app/cenfopay/config.py:10, 13 @e8018c3e | Se corrigen esta semana (leer del entorno); el valor viejo queda en el historial | Revocar y rotar; prueba test_secret_key_se_inyecta_desde_el_entorno | Karina Montero | 2026-12-31 |

### Ficha de incidente INC-001 · Secretos expuestos en el historial de git

- **Detección:** 2026-11-30, con Gitleaks sobre el historial completo (10 commits): 6 hallazgos CRÍTICA.
- **Qué se filtró:** token de integración y contraseña de QA (`despliegue/credenciales-qa.env`), SECRET_KEY de Flask y contraseña de la base de datos (`app/Dockerfile`), SECRET_KEY y token de integración (`app/cenfopay/config.py`). En esta ficha solo se nombran los secretos, sin copiar sus valores.
- **Desde cuándo:** desde el primer commit (`e8018c3`, <fecha>). El archivo de credenciales de QA entró en `d9db9ff`, <fecha>, y se «borró» en el commit «Eliminar archivo de credenciales», <fecha>, pero sigue visible en el historial.
- **Exposición:** cualquier persona con acceso al repositorio, o a una copia, puede leerlos hojeando el historial. Borrar no es revocar.

**Qué voy a hacer (en orden):**
1. **Revocar:** cancelar de inmediato el token de integración, la contraseña de QA, la contraseña de la base de datos y la SECRET_KEY.
2. **Rotar:** generar valores nuevos y guardarlos fuera del código (secretos de GitHub o variables de entorno).
3. **Investigar:** revisar los registros del servicio de tipo de cambio y de la base de datos desde <fecha del primer commit> para detectar usos no autorizados.
4. **Limpiar el código:** `config.py` lee los secretos del entorno; Gitleaks se activa en la política para bloquear secretos nuevos.
5. **Anotar el caso:** esta ficha y la tabla de riesgos residuales.

- **Responsable:** Karina Montero · **Estado:** en curso.

## 5. Excepciones aprobadas
| Herramienta | ID | Justificación | Responsable | Vence |
|-------------|----|---------------|-------------|-------|
| | | | | |
