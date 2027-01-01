# Aegis BETA 1 — distribución pública de pruebas
**CarlitosOrig**

Esta distribución reúne Aegis BETA 1, el instalador rediseñado y el ejecutable gráfico nativo ya compilado. Sustituye el ZIP anterior y los parches del CMD. No requiere .NET Framework para compilar el lanzador.

## Opción recomendada: instalar en Windows
1. Cierra cualquier Aegis en la bandeja del sistema: **Salir de Aegis**.
2. Extrae completamente el ZIP a una carpeta. No ejecutes los archivos desde el interior del ZIP.
3. Abre **Instalar_Aegis.cmd** y pulsa Instalar. No se solicita aceptar términos en este paso.
4. Espera la descarga de dependencias y pulsa Abrir Aegis. En el primer inicio, lee y acepta los términos y condiciones antes de que comiencen los monitores. Para los siguientes arranques, busca Aegis en el menú Inicio (acceso a Aegis.exe).
5. Si tienes un acceso antiguo anclado a la barra de tareas, desánclalo y vuelve a anclar el nuevo acceso.

Se necesita Windows de 64 bits, Python 3.11, 3.12 o 3.13 de 64 bits con Tkinter y conexión a Internet durante la instalación de dependencias. No se necesitan permisos de administrador, Ollama ni un compilador. La consola que acompaña al instalador es temporal; el ejecutable de Aegis está diseñado para iniciar sin consola.

La instalación está en `%LOCALAPPDATA%\Programs\Aegis`, separada del proyecto original. Si ya existe una Beta instalada mediante el instalador anterior, ciérrala y desinstálala primero desde Configuración > Aplicaciones; la desinstalación conserva los datos y claves. No elimines %LOCALAPPDATA%\Atlas.

## Opción para quien ya tiene el proyecto y .venv
Si ya ejecutabas Aegis desde tu carpeta del proyecto (por ejemplo, Documents\Atlas Shield):
- Cierra Aegis por completo y guarda una copia de la carpeta del proyecto.
- Extrae el contenido del ZIP directamente dentro de esa carpeta, reemplazando los archivos de la aplicación. Conserva la carpeta .venv existente.
- Abre **Aegis.exe**, situado junto a main.py. No abras main.py con Python ni un acceso antiguo si quieres evitar la consola.
- Si el lanzador no encuentra los archivos y el entorno virtual, ofrece un selector para elegir el archivo main.py de una carpeta que contenga Aegis Beta y un entorno .venv o venv.
- Si no tienes un entorno virtual funcional, usa el instalador gráfico de la opción anterior.

## Datos, preferencias y desinstalación
La beta reutiliza el historial y las preferencias en `%LOCALAPPDATA%\Atlas` y las credenciales existentes en Windows. Haz una copia de seguridad de Atlas con la aplicación cerrada antes de probar actualizaciones. No activa por su cuenta el inicio automático. Si estaba habilitado en una instalación anterior, revisa la preferencia desde Ajustes; una entrada de otro proyecto no se sobrescribe.

Para desinstalar la instalación registrada: sal por completo de Aegis y utiliza **Desinstalar Aegis** en Inicio, **Aegis** en Configuración > Aplicaciones > Aplicaciones instaladas, o **Desinstalar_Aegis.cmd** del ZIP.
Se retiran los archivos instalados, accesos, registro y el inicio automático de esa instalación si se activó. Se conservan los datos, credenciales, exportaciones, la copia del proyecto original y cambios manuales de seguridad. Para retirarlos o revertirlos, revisa primero las funciones correspondientes dentro de Aegis. La ejecución directa desde un proyecto no crea una instalación registrada.

## Documentación y límites
- Ayuda > Guía de uso.
- Ayuda > Términos: se aceptan al primer arranque, no durante la instalación. La aceptación es local; se vuelve a solicitar si el documento cambia.
- Ayuda > Créditos: CarlitosOrig.
- Las 29 pestañas y monitores de la actualización mayor 0.40 siguen presentes.
- Aegis.exe es un lanzador gráfico nativo x64 con el logo oficial; no contiene Python ni todas las bibliotecas. La descarga no es un ejecutable autónomo de la aplicación ni está firmada digitalmente.
- El icono oficial se asigna a la ventana y a la barra de tareas de Windows.
- El desinstalador utiliza PowerShell con la política de ejecución limitada a su proceso.
- Los archivos y el código de arranque han sido verificados localmente, incluyendo pruebas del PE con APIs Windows simuladas. No se ha comprobado la instalación completa ni las APIs reales en Windows 11 desde el entorno Linux de desarrollo.
- Las dependencias se resuelven desde requirements.txt, sin lockfile; pueden variar con el tiempo. Beta destinada a evaluación. Los términos son una propuesta de condiciones de uso; su revisión jurídica y la firma digital quedan pendientes antes de una distribución estable.

Aegis supervisa señales: no sustituye un antivirus y un estado operativo no garantiza que no existan amenazas.
