# Aegis (antes Atlas) — Hoja de ruta

## Objetivo
Asistente de ciberseguridad para usuarios sin conocimientos técnicos.
Explicar la señal, indicar incertidumbre y recomendar acciones seguras.
Complementar Defender; no presentarse como un antivirus autónomo.

## Estado actual: v0.40 Alpha (29 pestañas directas; pendiente de validación Windows)
| Área | Estado |
|---|---|
| Procesos | Detección heurística y firmas, no garantiza ausencia de malware |
| Terminal | WMI si disponible y sondeo de respaldo |
| Registro | Cambios en ubicaciones vigiladas, no registro completo |
| Arranque | Inventario Run/RunOnce y carpetas; cambios en sesión; firma manual, control reversible de Run del usuario y gestión mediante Windows |
| Micrófono | Sesiones activas de captura, detección parcial |
| Cámara | Registro, FrameServer y energía PnP; cobertura parcial, no confirma grabación |
| Conexiones | Destinos y PID; revisión heurística, reputación opcional y bloqueos salientes manuales reversibles |
| Tráfico | Bytes por interfaz; medición ETW por aplicación confirmada por el desarrollador en su PC |
| Enlaces | Heurísticas locales; reputación manual opcional VirusTotal |
| Protección | Consultas Defender/firewall, análisis rápido y análisis de archivo |
| Auditoría | Siete comprobaciones de configuración y recomendaciones; no escanea todas las vulnerabilidades |
| USB | Inventario, conexión/desconexión por sondeo, reconocimiento local y análisis manual de unidades compatibles |
| Acceso remoto | Correlación de herramientas conocidas; no verifica sesiones ni cubre nombres modificados |
| Alertas | Historial local, prioridades y recomendaciones |
| Diagnóstico | 13 fuentes/modos, frescura de las consultas y avisos de disponibilidad; no es supervisor externo |
| Asistente | Diccionario local, explicación contextual de avisos y consulta opcional a Ollama, modelo real pendiente |

| Nuevos inventarios | Servicios, tareas, programas, DNS/proxy, Hosts, SMB, descargas, raíz de confianza, sesiones, almacenamiento; comparación en sesión y cobertura parcial visible |
| Confianza | Silencia notificaciones heurísticas específicas sin ocultar el aviso ni modificar Defender |
| Historial y alertas | Filtros SQL combinados, correlación por identidad de proceso, agrupación de notificaciones |
| Ajustes | Intervalos de consulta configurables y arranque opcional por usuario |

| Segundo plano | X oculta a la bandeja; salida explícita; inicio automático desactivado por defecto; opcional desde Ajustes |

## Próximas etapas
- Refinar correlación y reducir falsos positivos con reglas verificables, no con decisiones autónomas de IA.
- Medir CPU y RAM durante varios minutos en reposo, al abrir todas las páginas y al minimizar; comparar con v0.30 también con el Administrador de tareas (incluidos procesos auxiliares). Revisar trazas de rendimiento antes de cambiar frecuencias de detección.
- Validar navegación, ajustes de tamaño, escalado de Windows, columnas técnicas, selección de filas, avisos mientras otra sección está abierta y uso por personas no técnicas.
1. Validación de metadatos ETW TCP/UDP IPv4: completada en el equipo de pruebas.
2. Probar IPv6 y ampliar la validación de tráfico en otros Windows,
   pérdida de eventos, rendimiento, cierre y atribución.
3. Reglas de red e historial iniciales incorporados en v0.22. Validar falsos positivos y ofrecer controles de retención.
4. Reputación opcional de enlaces, IP y archivos incorporada; probar proveedores con claves personales y validar permisos/licencias.
5. Validar bloqueos manuales del firewall en Windows. Continuar con permisos mínimos, estabilidad, consumo y ajustes.
6. Pruebas Windows 10/11, x64 y hardware distinto; comprobar dependencias,
   instalador, firma, despliegue, desinstalación y recuperación.

## Restricciones y riesgos técnicos
- No desactivar Defender, UAC, servicios ni cambiar ACL de archivos para detectar.
- Detección parcial debe ser visible; sin datos no significa equipo seguro.
- Evitar acciones destructivas automáticas y recolección innecesaria.
- Aegis se ejecuta en la sesión del usuario; no es aún servicio persistente.
- Compatibilidad con otros equipos, arquitecturas y versiones no validada.
- El código original depende de Windows y del entorno Python del desarrollador.

## Gestión del código
Fuentes de v0.17 recibidos del desarrollador; se excluyeron los .pyc y
__pycache__. Los cambios posteriores se documentarán aquí y en CHANGELOG.md.
El diagnóstico de tráfico sigue disponible como prueba independiente. v0.18 incluye el monitor ETW nativo.
