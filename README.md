<p align="center"><img src="assets/logo.png" alt="Logotipo de Aegis" width="110"></p>

# Aegis — BETA 1

Aegis es una herramienta de supervisión y diagnóstico de seguridad para Windows, desarrollada por **CarlitosOrig**. Permite observar el estado del equipo, sus procesos, conexiones y cambios de configuración desde una interfaz compacta, sobria y local.

**Aegis no es un antivirus ni sustituye Microsoft Defender.** Sus alertas son señales que requieren interpretación; no garantizan que un equipo esté libre de amenazas.

## Descargar

La distribución de BETA 1 se prepara como `Aegis_BETA_1.zip`, con el ejecutable gráfico, el instalador, el desinstalador y las fuentes.

## Funciones

- Comprobación del estado de Defender y Firewall; análisis manual mediante Defender.
- Monitores de procesos, árbol padre-hijo, terminal, registro, arranque, servicios, tareas y programas.
- Conexiones y tráfico, alertas de DNS, proxy y archivo Hosts.
- Privacidad de cámara y micrófono, USB, recursos compartidos y sesiones de usuario.
- Comprobaciones de archivos, enlaces, descargas, certificados y almacenamiento.
- Historial con filtros, agrupación de alertas y aplicaciones de confianza.
- Ayuda local, guía integrada, términos de uso y créditos.
- Reputación opcional con VirusTotal y AbuseIPDB; Ollama es completamente opcional.

## Instalación

1. Extrae completamente el paquete.
2. Ejecuta `Instalar_Aegis.cmd` y pulsa **Instalar**.
3. Abre Aegis desde el menú Inicio.
4. Lee y acepta los términos al primer inicio, antes de que se active la supervisión.

Requisitos: Windows de 64 bits, Python 3.11–3.13 x64 con Tkinter y conexión a Internet durante la instalación de dependencias. El ejecutable incluido es un lanzador gráfico, no una aplicación autónoma con Python integrado. No requiere privilegios de administrador para la instalación.

El inicio automático es opcional. Algunas comprobaciones necesitan permisos de Windows o características compatibles.

Para desinstalar, cierra Aegis desde la bandeja y usa Desinstalar Aegis en el menú Inicio o en Aplicaciones instaladas. La desinstalación conserva preferencias, historial, credenciales y los cambios de seguridad que hayas realizado manualmente.

## Código fuente

Si prefieres ejecutar el proyecto sin instalarlo:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Después abre `Aegis.exe` junto a `main.py`.

| Directorio | Contenido |
|---|---|
| `core/` | Monitores, almacenamiento local y lógica de seguridad |
| `ui/` | Interfaz PySide6 |
| `assets/` | Identidad visual |
| `docs/` | Guía, términos y créditos |
| `setup/` | Instalador, desinstalador y fuentes del lanzador nativo |
| `tests/` | Pruebas automatizadas |

Pruebas:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Privacidad y estado de desarrollo

Los datos de supervisión, las preferencias y las claves se guardan en el equipo. Las claves de API utilizan el Administrador de credenciales de Windows; no se distribuyen en el repositorio. Las consultas de reputación externas y Ollama son opcionales.

BETA 1 es una versión de evaluación: puede contener errores y omitir actividad. No contiene telemetría de publicación ni pretende sustituir las protecciones de Windows. El lanzador no está firmado digitalmente.

No publiques claves API, rutas sensibles, direcciones privadas ni informes completos en incidencias públicas. Describe el problema, la versión de Windows y la pestaña afectada sin incluir datos personales.

Consulta [la guía](docs/GUIA.txt), [los términos](docs/TERMINOS.txt), [los créditos](docs/CREDITOS.txt) y [los cambios](CHANGELOG.md).

**Desarrollo: CarlitosOrig.**

**Crédito de la imagen del logotipo:** NASA (fuente indicada por CarlitosOrig; crédito específico pendiente de confirmar). Aegis no está afiliado a la NASA ni cuenta con su respaldo. [Directrices de uso de imágenes de NASA](https://www.nasa.gov/nasa-brand-center/images-and-media/).
