# BETA 1 — distribución pública de pruebas

- Nombre visible BETA 1.
- Términos de uso solicitados al primer arranque, antes de activar monitores; aceptación local vinculada a la huella del documento.
- Instalador gráfico monocromático más compacto, sin términos; ejecutable precompilado.
- Icono oficial en la ventana, barra de tareas, menú Inicio y bandeja.
- Se conservan datos, configuración, credenciales y 29 pestañas.

# 0.50 Beta 1 — paquete completo con lanzador nativo

- Aegis.exe precompilado (Windows x64, subsistema gráfico); no requiere compilación local.
- Instalador utiliza el mismo ejecutable y los accesos registrados; detección de proyectos y selector manual de main.py.
- Conserva la beta, el desinstalador, términos, guía, créditos y las 29 pestañas.

# 0.50 Beta 1 — corrección del lanzador

- Acceso gráfico Aegis.exe compilado en Windows, con Python iniciado sin consola.
- Actualización del acceso e inicio automático existente; desinstalación compatible.
- No modifica monitores, datos ni credenciales.

# 0.50 Beta 1

- Instalador gráfico por usuario con aceptación expresa de términos y entorno virtual independiente.
- Accesos del menú Inicio y registro de desinstalación; desinstalador con conservación de datos.
- Guía, términos y créditos a CarlitosOrig integrados en Ayuda.
- Logotipo aportado por CarlitosOrig en bandeja, accesos, instalador y créditos.
- Identidad de versión centralizada y bloqueo de instancias simultáneas de la beta.
- Conserva las 29 pestañas y monitores de 0.40 Alpha.

# Registro de versiones de Aegis (antes Atlas)

## v0.40 Alpha — Actualización mayor
- Once pestañas directas nuevas: Servicios, Tareas, Programas, DNS y proxy, Hosts, Compartidas, Descargas, Certificados, Sesiones, Discos, Confianza. Total: 29. Tema monocromático y logo superior oculto.
- Consultas de inventario escalonadas fuera del hilo GUI; comparación de cambios en sesión, alcance y errores visibles, integración en Historial y Diagnóstico. Lecturas parciales no generan retiradas.
- Descargas con firma local manual y enlace a Archivos; almacenamiento con alerta de espacio escaso o estado físico de advertencia informado.
- Árbol de procesos padre/hijo con identificación de creación; búsqueda específica de conexiones por programa, IP o puerto; historial de privacidad; filtros combinables de historial.
- Confianza limitada a notificaciones heurísticas de Procesos, sin borrar avisos. Correlación por PID y creación conocida, agrupación de avisos relacionados sin suprimir escaladas o críticos.
- Preferencias persistentes de intervalos e inicio opcional con Windows mediante entrada propia de HKCU Run. Sin dependencias nuevas; Ollama opcional.
- 139 pruebas aprobadas, cinco pendientes de Windows/PySide6. Arnés visual Qt 5 con datos de demostración, no ejecución integral en Windows.

## v0.34.2 Alpha — Pestañas directas
- Las 18 secciones tienen una pestaña independiente en una sola fila superior. Sin grupos ni subtabs; si el ancho no basta se muestran flechas de desplazamiento.
- Ancho inicial adaptado a las pestañas y pantalla disponible, diseño monocromático intacto.

## v0.34.1 Alpha — Interfaz monocromática
- Texto blanco sin indicadores de color; estados visibles por sus etiquetas. Superficies, botones y gráficos en grises. Tráfico distingue las curvas por trazo continuo o discontinuo.
- Icono de ventana transparente, icono de bandeja independiente conservado. El icono de la barra de tareas puede variar según Windows.
- Sin modificaciones en las funciones de supervisión.

## v0.34 Alpha — Interfaz compacta y utilidades locales
- Ventana restaurable de 800 × 560 al iniciar, redimensionable. Seis pestañas principales con apartados secundarios; conserva los 18 índices y recuerda el último apartado de cada grupo durante la sesión.
- Tema grafito de herramienta clásica, campos rectangulares, grupos delimitados, textos y tablas más compactos. Inicio muestra alertas, estado de consultas, Defender, privacidad y actividad sin encabezados grandes. Indicador del consumo del proceso principal y herramientas en el pie.
- Informe de diagnóstico con previsualización, copia y exportación TXT local. Omite detalles libres de monitores, avisos, claves, rutas e IP.
- Comparación de huellas SHA-256 en Protección > Archivos, sin claves API ni conexión. Una coincidencia de hashes no garantiza seguridad ni autenticidad.
- Conserva bandeja, monitores, frecuencias, configuración y base de eventos. Ollama sigue siendo opcional.
- 119 pruebas aprobadas; 5 omitidas por falta de PySide6/Windows. Vista de inicio y navegación comprobadas mediante un arnés Qt 5 con datos simulados; ejecución real de Qt 6 y monitores de Windows aún pendiente.

## v0.33.2 Alpha
- Corrige AttributeError al explicar avisos procedentes de SQLite: conversión de sqlite3.Row a dict tanto en el contexto como en el diálogo.
- Prueba de regresión con la consulta real EventStore.alert_groups() y un aviso USB en una base temporal. La prueba Qt también usa sqlite3.Row.

## v0.33.1 Alpha
- Explicar aviso abre un diálogo modal independiente con la explicación local, incluso sin Ollama.
- Abrir asistente de IA transfiere únicamente el resumen permitido después de cerrar el centro de alertas; no inicia ninguna consulta automáticamente.
- Ayuda indica qué debe hacer el usuario si faltan el consentimiento o un modelo instalado. Se informa de los errores de apertura.
- Conserva el funcionamiento en segundo plano de v0.33.

## v0.33 Alpha
- La X oculta la ventana en la bandeja de Windows sin ejecutar los cierres de monitores. Si no hay bandeja, se solicita confirmar la salida. Menú Abrir Aegis, Ver alertas y Salir de Aegis; también salida desde Ajustes.
- Se conserva la recogida de datos y las notificaciones al ocultar la ventana; se pospone el repintado de las tablas que ya usaban la política de presentación. Al restaurar, se actualiza la página activa.
- Explicar aviso abre Ayuda con una explicación local y un resumen acotado, sin transferir títulos ni detalles técnicos originales. Consulta generativa opcional por petición explícita al modelo local Ollama; no ejecuta acciones ni modifica prioridades.
- Sin Ollama sigue disponible la guía local. No se añade inicio automático, servicio de Windows ni nuevas reglas de detección.

## v0.32 Alpha
- Pestaña Diagnóstico con 13 fuentes y modos de supervisión: estado, último intento, última lectura útil, explicación y acceso a la sección correspondiente.
- Distingue operativo, limitado, sin datos, error, sin actualizar, esperando y medición manual detenida. Los estados provienen de las consultas existentes; no se realizan sondeos adicionales.
- Distingue errores de cámara/micrófono; comprueba si WMI funciona o se usa sondeo de respaldo; cobertura del registro, red, USB, arranque, acceso remoto, protección y lectura de avisos. ETW sigue siendo manual.
- Resumen en Inicio y notificación local ante errores, ausencia de datos o caducidad persistentes (dos evaluaciones, intervalo mínimo de 60 s y una notificación por episodio). No se registran como malware; no modifica permisos ni reinicia servicios.
- Detección de excepciones de actualización con reporte de estado e invalidación de muestras de red/proceso si fallan. El diagnóstico es interno y no puede avisar si Aegis está cerrado, congelado completamente o no arranca.
- 109 pruebas automatizadas aprobadas y tres pruebas de interfaz Qt pendientes en Windows.

## v0.31.2 Alpha
- Recupera las 17 pestañas horizontales superiores y elimina el menú lateral, dejando todo el ancho disponible para las páginas. Desplazamiento de pestañas en tamaños estrechos.
- Conserva la ventana maximizable, opta por etiquetas breves y mantiene los índices lógicos, las funciones y optimizaciones anteriores.
- 97 pruebas aprobadas; dos pruebas visuales Qt requieren Windows y no se ejecutaron en Linux.

## v0.31.1 Alpha
- Corrige fallo de inicio en Procesos por referencia nula al trasladar una etiqueta entre layouts. Crea los controles directamente en su fila y conserva la interfaz de v0.31.
- 96 pruebas aprobadas; prueba adicional de construcción Qt omitida en Linux (requiere Windows y PySide6).

## v0.31 Alpha
- Ventana normal de Windows con maximizar/restaurar/minimizar, inicio maximizado. Menú lateral agrupado, sin logo ni pestañas horizontales cortadas.
- Áreas desplazables y tablas con altura mínima, selección de fila, columnas técnicas opcionales en Procesos, Terminal, Registro, Privacidad e Historial. Doble clic abre una copia textual de la fila. Panel ajustable de proceso seleccionado con ruta, motivo, firma y SHA-256.
- Los monitores mantienen su frecuencia original y siguen registrando alertas e historial si su página está oculta o la ventana minimizada. Se pospone el repintado de tablas de procesos, terminales, registro, privacidad, red, tráfico de interfaz e historial. Actualización al navegar/restaurar.
- Reutiliza celdas sin cambios en Procesos y Terminal, elimina una consulta duplicada de terminal, solo sondea consultas manuales de reputación durante una operación. Verificador de firmas consulta candidatos cada dos segundos en reposo y conserva el sondeo de resultados en curso.
- Ajustes muestra CPU normalizada por CPU lógica y memoria residente del proceso principal; no incluye procesos auxiliares. No se afirma una reducción de consumo medida hasta probar Windows.
- 96 pruebas automatizadas aprobadas. Integración visual PySide6 y medición real pendientes.

## v0.30 Alpha
- Pestaña Acceso remoto: coincidencias por nombres habituales de ejecutables y registros de instalación (Uninstall), entradas de arranque observadas y conexiones TCP establecidas. Lista conservadora de herramientas conocidas; no autentica el producto ni demuestra sesiones remotas.
- Reutiliza las muestras de procesos, red y arranque; añade hora de creación de proceso y verifica PID, fecha y ruta para atribuir conexiones. Distingue fuentes ausentes y muestras antiguas.
- Consulta registros de instalación en segundo plano (cada minuto). No utiliza Win32_Product ni ejecuta desinstaladores.
- Aviso como máximo una vez por producto en ejecución durante la sesión; cliente RDP informativo. Abre Archivos o el diálogo de bloqueos de Aegis para rutas compatibles seleccionadas; no bloquea ni finaliza procesos automáticamente.
- 91 pruebas automatizadas aprobadas. Integración Windows y Qt pendiente de validación.

## v0.29 Alpha
- Pestaña USB: inventario de nodos USB presentes con agrupación por ancestro físico cuando Windows lo permite, nombre y fabricante informados, tipo, reconocimiento y hora de primera observación.
- Sondeo en segundo plano cada 8 segundos, con espera limitada. Registra conexiones y desconexiones observadas desde la primera lectura; una consulta fallida no se interpreta como desconexión. Reconoce dispositivos mediante huella local persistente, sin guardar el identificador PnP original.
- Unidades USB de almacenamiento: identifica discos BusType USB y particiones con letra no pertenecientes al arranque/sistema. Análisis personalizado con Defender previa confirmación y comprobación de identidad del volumen antes/después. No aplica remediación desde ese análisis ni ejecuta archivos.
- Los dispositivos no reconocidos generan avisos, no bloqueos. El reconocimiento no certifica seguridad. Los teléfonos MTP no son unidades de disco compatibles. El estado de almacenamiento puede requerir permisos.
- 81 pruebas automatizadas aprobadas; WMI, dispositivos reales y Qt pendientes de validación Windows.

## v0.28 Alpha
- Pestaña Auditoría: búsqueda de actualizaciones de software pendientes (clasificaciones de seguridad/críticas), UAC, Escritorio remoto, SMBv1, BitLocker en unidades fijas con letra, carpetas SMB compartidas y Secure Boot.
- Consulta manual en segundo plano con resultados parciales, estados Correcto/Revisar/Sin datos, explicaciones y acceso a herramientas de Windows. Registra solo el resumen en Historial.
- Windows Update usa metadatos locales de forma predeterminada; consulta en línea opcional con confirmación. Una caché vacía no confirma que Windows esté actualizado. No instala actualizaciones ni cambia políticas.
- Permisos, ediciones, resultados parciales o errores no se convierten en resultado positivo. No es escáner de CVE ni comprueba accesibilidad de red o todas las vulnerabilidades.
- 69 pruebas automatizadas aprobadas. Consultas de Windows y Qt pendientes de validación nativa.

## v0.27.1 Alpha
- Arranque: nuevo control directo y reversible para valores compatibles de Run de la cuenta actual. Guarda copia cifrada con DPAPI antes de retirar únicamente el valor seleccionado. No modifica StartupApproved, RunOnce, HKLM, servicios, ni otras ubicaciones.
- Reactivar restaura únicamente una copia de Aegis, sin sobrescribir valores existentes distintos. Comprueba que el ejecutable local siga disponible y excluye componentes de sistema y protección reconocidos.
- La copia se conserva tras errores o cierre; se verifica el registro después de cada operación. No se garantiza el arranque efectivo porque Windows conserva su política de aprobación y puede haber otros mecanismos.
- 56 pruebas automatizadas aprobadas, con registro y cifrado simulados. Interfaz y DPAPI reales pendientes de validar en Windows.

## v0.27 Alpha
- Pestaña Arranque: inventario de Run y RunOnce del usuario y equipo (vistas disponibles), y carpetas de inicio personal y común. Sondeo cada 15 segundos en segundo plano.
- Cambios desde la primera lectura de la sesión: nuevas entradas y modificaciones generan avisos; RunOnce y retiradas son información. Una ubicación no accesible no se interpreta como retirada.
- Comprueba manualmente la firma del ejecutable local identificado y muestra el firmante. Abre Archivos para consultar Defender o VirusTotal; no ejecuta el archivo ni consulta reputación automáticamente.
- Activación/desactivación mediante Configuración oficial de Windows: no escribe en el registro ni elimina entradas. No afirma conocer el estado real de habilitación, no resuelve accesos directos y no cubre tareas programadas, servicios o todos los métodos de inicio.
- 46 pruebas automatizadas aprobadas; falta validar interfaz y APIs nativas de Windows.

## v0.26 Alpha
- Conexiones: botón Bloqueos para consultar y gestionar reglas salientes persistentes del firewall de Windows.
- Permite bloquear manualmente una IP pública individual o un ejecutable local no protegido, previa confirmación. El bloqueo de la aplicación incluye la red local.
- Lista y retira únicamente reglas propias identificadas. No realiza bloqueos automáticos, no modifica perfiles ni deshabilita protecciones. Muestra el estado de la regla, no afirma que se haya verificado la conectividad.
- Operaciones en segundo plano, comprobación posterior del estado y registro de cambios confirmados en Historial.
- 37 pruebas automatizadas aprobadas, con transporte del firewall simulado; pendiente de probar interfaz y reglas reales en Windows.

## v0.25.1 Alpha
- Resultado de Defender en lenguaje sencillo: archivo, estado y explicación; los detalles técnicos originales quedan detrás de un botón.
- Reconoce explícitamente la salida inglesa observada de Defender (tres líneas, archivo correspondiente, código 0, sin stderr). Otras variantes se muestran como análisis completado sin confirmar ausencia de amenazas. No se deduce seguridad solo del código de salida.
- 31 pruebas simuladas aprobadas, incluidas salidas correspondientes, no correspondientes, ambiguas y códigos diferentes de cero. Interfaz pendiente de probar en Windows.

## v0.25 Alpha
- Archivos: análisis personalizado de un archivo local mediante Microsoft Defender (MpCmdRun), sin clave API. Solicita confirmación, muestra salida y distingue código 0, código 2, errores y tiempo agotado.
- El análisis se realiza sin remediación de ese análisis personalizado; no modifica la configuración global ni desactiva la protección existente. Defender puede aplicar sus políticas normales de protección en tiempo real.
- No ejecuta el archivo seleccionado ni usa shell. Busca MpCmdRun en las ubicaciones de instalación de Windows, valida el archivo local.
- Evita iniciar simultáneamente análisis rápido y análisis de archivo desde la aplicación. Aviso opcional de revisión si Defender devuelve un resultado ambiguo.
- 29 pruebas simuladas aprobadas; falta verificar el ejecutable de Defender y la interfaz en Windows. No se modifican las integraciones previas de reputación.

## v0.24.1 Alpha
- Corrección de formato al guardar claves: CredWrite de pywin32 recibe una cadena Unicode y CredRead devuelve bytes UTF-16LE.
- Los mensajes de error de Windows incluyen código numérico cuando existe, sin revelar claves.
- 23 pruebas simuladas aprobadas, incluyendo un backend estricto que replica la diferencia de formato de escritura y lectura.

## v0.24 Alpha
- Nueva pestaña Archivos: calcula SHA-256 local y consulta VirusTotal sin subir archivos. Procesos abre esta pestaña para el ejecutable seleccionado.
- Enlaces conserva su análisis local; al guardar una clave VirusTotal aparecen los controles para consultar el enlace o dominio y ver el informe en la misma pantalla.
- Conexiones conserva la consulta IP de AbuseIPDB; diálogo limitado a IP.
- Ajustes administra las claves de ambos servicios por separado con Windows Credential Manager, credencial genérica y persistencia local al equipo. No se guardan claves en archivos de configuración. No se prueban automáticamente al guardarlas.
- Guardado, lectura, eliminación y errores simulados; 22 pruebas automatizadas aprobadas. No se ha ejecutado Qt ni el almacén real de Windows en este entorno.

## v0.23 Alpha
- Consulta manual de reputación: AbuseIPDB para IP pública; VirusTotal para dominios, enlaces HTTP(S) sin parámetros/fragmentos/credenciales y archivos mediante SHA-256.
- Accesos desde Ajustes, Conexiones, Enlaces y Procesos, sin cambiar la navegación.
- Solo consultas GET de informes existentes, hosts oficiales fijos y HTTPS; no se siguen redirecciones, no se abren enlaces analizados, no se suben archivos ni se reportan direcciones. Claves en memoria durante la sesión; consentimiento por consulta.
- Resultados con métricas y limitaciones. Avisos locales opcionales (enlace: solo dominio); no bloquea automáticamente. Una consulta sin informe no significa que sea seguro.
- Límites de consulta, errores y respuesta malformada manejados. Cálculo de huella local en segundo plano, hasta 512 MB.
- Pruebas automáticas: 17 aprobadas (8 de red, 9 de reputación con transporte simulado y SQLite temporal). Sintaxis verificada. Falta validar interfaz Qt/Windows y servicios reales con claves del usuario.
- VirusTotal API pública solo para uso permitido no comercial y no como sustituto de un antivirus. Revisar licencia antes de distribuir comercialmente.

## v0.22 Alpha
- Conexiones: evaluación local de actividad TCP pública establecida y escuchas en todas las interfaces cuando el ejecutable se ubica en una carpeta Temp/Tmp o usa un nombre habitual de Windows fuera de su ubicación esperada.
- Exige muestras separadas por al menos tres segundos y reinicia la observación tras desaparición, error o intervalo superior a quince segundos. Un aviso por ruta, regla y actividad durante la sesión; las alertas persistentes siguen en Historial.
- Los destinos nuevos siguen siendo información, no amenazas. Las filas no evaluadas y los datos no disponibles se distinguen de las filas sin coincidencias.
- Pestaña Conexiones con filtro Por revisar, motivos, acciones y acceso al centro de avisos. Conserva la interfaz de v0.21 y no bloquea tráfico.
- Ocho pruebas automatizadas de reglas, identificación y persistencia aprobadas. Interfaz Qt y captura Windows no ejecutadas en esta revisión.

## v0.21 Alpha
- Interfaz de utilidad de escritorio, con pestañas directas, controles convencionales, grupos de información y tema oscuro neutro.
- Ventana inicial de 960 × 600, sin maximización, logo, menús agrupados ni inspector lateral.
- Inicio resume avisos, protección de Windows, señales de cámara/micrófono y actividad. Los detalles y el historial conservan sus pantallas.
- Diccionario accesible de forma predeterminada en Ayuda. La IA generativa sigue siendo opcional y requiere un modelo Ollama local.
- Se conservan los motores existentes; no se añade un nuevo detector de anomalías de red.
- Pruebas de sintaxis, inicio/cierre simulado, navegación de doce pestañas, estados, revisión de avisos y conector de IA simulado superadas fuera de Windows.

## v0.20 Alpha
- Interfaz gráfica estilo TUI: tipografía monoespaciada, tonos oscuros, bordes rectos, navegación superior con opciones agrupadas y ventana de inicio de 1120 × 720 sin maximización automática.
- Inicio con datos de los monitores, estado de protección de Windows y registro reciente; inspector de avisos seleccionable y ocultable, explicaciones, detalles y revisión individual.
- Las señales activas de cámara y micrófono se presentan como observaciones informativas, no se convierten en nuevas alertas.
- Todos los monitores, el análisis rápido de Defender y el historial anteriores se conservan. La página Protección reúne el antiguo panel de diagnóstico completo.
- Ajustes muestra disponibilidad de notificaciones y permite probarlas; no se añade ninguna acción automática de bloqueo.
- Asistente local y conector Ollama anteriores conservados. El modelo generativo real sigue pendiente de instalar y probar.
- Pruebas de construcción, navegación de 12 páginas, inicio/cierre simulado, revisión de eventos, UI y cálculo básico aprobadas fuera de Windows. Los monitores nativos Windows deben validarse en el PC de prueba.

## v0.19 Alpha (2026-12-30)
- Nuevo nombre Aegis. Se conservan los identificadores internos y la carpeta de datos anterior para no perder historial ni cambiar el protocolo ETW.
- Centro de operaciones original: medidores circulares de CPU/RAM, estado de las comprobaciones y accesos a alertas, análisis rápido y asistente.
- Tema oscuro instrumental cian, marca gráfica propia y navegación de once pantallas.
- Asistente con 24 conceptos de seguridad y búsqueda local, no generativa.
- Integración opcional con Ollama por loopback mediante /api/tags y /api/chat. No se instala ni descarga ningún modelo automáticamente; las consultas son independientes. No se envía telemetría ni se ejecutan acciones.
- Prueba de construcción de las once páginas y render Qt en Linux, con monitores específicos de Windows sustituidos para la prueba. Prueba de API con servidor HTTP simulado y verificación de sintaxis completadas. Falta validar la aplicación completa en Windows y un modelo real de Ollama.
- El motor de alertas de red previsto se aplaza; esta versión se centra en identidad y ayuda al usuario.

## v0.18 Alpha (2026-12-30)
- Diagnóstico ETW confirmado por el desarrollador: 2.127 eventos, con PID y tamaño de transferencias TCP/UDP IPv4.
- Nueva pestaña Tráfico > Por aplicación, con medición opcional, tasas, totales y estado de calidad de los datos. Captura nativa ETW en tiempo real en un proceso separado, sin guardar archivos ETL ni contenido.
- Conserva el monitor por interfaz. El inicio de la medición requiere elevación y Python de 64 bits.
- Pruebas locales de agregación, filtrado, estructuras y sintaxis superadas; integración Qt y captura nativa pendientes de comprobar en Windows. IPv6 no validado en el equipo del desarrollador.

## v0.17 Alpha (2026-12-30)
- Monitor de energía de cámaras: identifica dispositivos PnP, detecta transiciones de reposo a D0, avisa y registra el regreso al reposo.
- El desarrollador confirmó el funcionamiento en su equipo Windows 11. No es una confirmación de cobertura en otros equipos ni de captura de vídeo.

## v0.16 Alpha
- Detector complementario de flujos de cámara por eventos de FrameServer.
- Probado con Cámara de Windows; Discord no generó esos eventos en el equipo de pruebas.

## v0.15 Alpha
- Centro de alertas, notificaciones, clasificación de prioridades y agrupación/revisión de eventos.
- Comprobado por el desarrollador en Windows.

## v0.14 Alpha
- Análisis rápido real de Microsoft Defender y comprobación de resultado; el desarrollador confirmó su funcionamiento.

## Versiones anteriores (resumen)
- Monitores de procesos, firmas digitales, terminales, registro, micrófono, conexiones y tráfico por interfaz.
- Detección WMI de terminales con sondeo de respaldo; WMI puede requerir elevación.
- Historial local y análisis estático de enlaces.
- Comprobaciones de protección de Defender y firewall.
