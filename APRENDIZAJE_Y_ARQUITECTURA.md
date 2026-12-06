# Aprendizaje y arquitectura de SentinelLog

SentinelLog es una CLI de análisis local y de solo lectura. El flujo de logs es **archivo → eventos normalizados → reglas → hallazgos → reporte**. El flujo de auditoría produce resultados de controles (y un hallazgo por cada control que falla). Typer recibe los argumentos, Rich presenta los resultados en consola y Jinja2 genera el tablero HTML. No hay procesos persistentes ni base de datos.

## De una línea a un evento

En `parsers.py`, `parse_line` separa primero el encabezado del mensaje. En modo `auto` elige el formato línea por línea:

- **auth.log tradicional:** separa el mes/día, la hora, el host y `proceso[pid]: mensaje`. Como no hay año ni zona, toma la fecha anual más reciente compatible con el mes/día y usa la zona local. No sirve para inferir con precisión la fecha de archivos archivados de otros años.
- **journalctl short-iso:** lee la fecha ISO 8601 con su offset, además del mismo encabezado de host y proceso. También reconoce el formato ISO que escribe rsyslog en instalaciones modernas de Ubuntu.
- **journalctl JSON:** carga un objeto por línea. `__REALTIME_TIMESTAMP` contiene microsegundos Unix; `MESSAGE`, el mensaje; `_HOSTNAME`, el host. Usa `SYSLOG_IDENTIFIER` o `_COMM` para el proceso, y `SYSLOG_PID` o `_PID` para el identificador.

Los tres producen un `Event`: fecha en UTC, host, proceso, PID opcional, tipo, usuario opcional, IP origen opcional y línea original. El proceso y el mensaje identifican fallos y éxitos de SSH, uso de sudo y altas de usuarios. Las IP válidas se normalizan, incluso en IPv6. Un mensaje bien formado que no corresponde a esos casos se registra como `other`; una línea no vacía sin encabezado válido aumenta el contador de líneas ignoradas.

## Cómo funciona la ventana deslizante

`detection.py` ordena los eventos por fecha para no depender del orden del export. Guarda una cola de fechas de fallos por IP, no un contador fijo que reinicia cada cinco minutos:

1. Al llegar un fallo, calcula **corte = hora del evento − tamaño de la ventana**.
2. Quita de la cola las fechas anteriores al corte. Un evento justo en el corte todavía cuenta.
3. Agrega el fallo nuevo. Al llegar a 5 fallos en 300 segundos se emite un hallazgo alto, con IP, número de intentos y ventana. No se emite uno nuevo por cada fallo mientras el recuento continúa por encima del umbral.

Por ejemplo, fallos a las 10:00:00, 10:00:30 y 10:01:30 pertenecen a la ventana de un evento a las 10:04:00; el primero ya no pertenece a la de las 10:05:01. La correlación de **éxito tras fallos** usa una cola independiente por host, IP y usuario: tres fallos recientes seguidos de un éxito generan un hallazgo crítico. El éxito consume ese historial para no repetir el hallazgo con otra conexión aceptada. El patrón amerita investigación, no demuestra por sí solo una intrusión.

## Los 12 controles de hardening

`audit.py` asigna severidad y devuelve `pass`, `fail` o `skip`. Los fallos tienen mapeo MITRE ATT&CK contextual; los controles omitidos no son hallazgos. Se omite un control cuando requiere root o no se logra inspeccionar su dato.

| Control | Criterio | Severidad si falla |
| --- | --- | --- |
| PermitRootLogin | La configuración efectiva general de `sshd -T` dice `no`. | Alta |
| PasswordAuthentication | La configuración efectiva general de SSH dice `no`. | Alta |
| MaxAuthTries | SSH permite entre 1 y 4 intentos. | Media |
| Firewall | UFW está activo o nftables tiene una cadena base con un enlace de entrada (`hook input`). No evalúa la política completa. | Alta |
| Actualizaciones automáticas | `unattended-upgrades` está instalado y habilitado en la configuración periódica efectiva de APT. | Media |
| SUID inesperado | No se detectan archivos regulares con el bit SUID fuera de la lista base en `/usr`. Adaptá esa lista al contexto de la distribución. | Alta |
| Escritura para cualquiera | No hay archivos regulares en `/etc` y `/usr/bin` con permiso de escritura para otros. | Alta |
| Permisos de shadow | `/etc/shadow` es un archivo regular con permisos como máximo `0640`. | Crítica |
| UID 0 adicional | Solo `root` tiene UID 0 en `/etc/passwd`. | Crítica |
| Contraseñas vacías | No hay campos de contraseña vacíos en `/etc/shadow`. Un campo bloqueado no es vacío. | Crítica |
| /tmp sin ejecución | El montaje que cubre `/tmp` tiene la opción `noexec`. | Media |
| ASLR | `kernel.randomize_va_space` tiene el valor `2`. | Alta |

## Mantener y ampliar las reglas

Los valores por defecto están en `src/sentinellog/rules.yaml` y se incluyen en el paquete. Guardá tus cambios en otro `rules.yaml` y pasalo con `--rules`. Solo hace falta declarar las claves que querés cambiar:

```yaml
ssh_brute_force:
  threshold: 7
  window_seconds: 180
ssh_success_after_failures:
  threshold: 4
sudo:
  enabled: false
```

```bash
sentinel logs --file samples/auth.log --rules rules.yaml
```

`enabled` es booleano; `threshold` y `window_seconds` son enteros positivos y aplican solo a las reglas de SSH. Un umbral menor aumenta la sensibilidad y puede producir más falsos positivos.

Para agregar una **regla nueva**, definí sus claves y valores en el YAML del paquete, y su comportamiento en `detect`. Si la señal todavía no se normaliza, agregá su clasificación en el parser. Creá el `Finding` con severidad, evidencia y técnica MITRE (ID y nombre), y agregá casos sintéticos para el caso positivo, los casos que no deben disparar y los límites de la ventana. YAML es configuración de detectores conocidos, no ejecuta expresiones.

El comando `report` comparte los mismos hallazgos. Su HTML no necesita servidor: el contenido estático funciona sin conexión y los gráficos usan Chart.js por CDN.

## De Sigma a una consulta para un SIEM

[Sigma](https://sigmahq.io/) describe detecciones en YAML sin atarlas al lenguaje de consulta de un SIEM. En [`sigma/`](sigma/) están las cuatro detecciones de logs con sus etiquetas ATT&CK. No son el `rules.yaml` del CLI: Sigma espera eventos ya normalizados, con `event_type` y, para SSH, `host`, `src_ip` y `user`. Si tu SIEM usa otros nombres o valores, adaptá el pipeline de ingestión o de conversión; las reglas no leen syslog ni el JSON crudo del journal.

Para traducir la regla de sudo a una consulta de Splunk sin instalar un SIEM:

```bash
pipx install sigma-cli
sigma plugin install splunk
sigma convert -t splunk sigma/sudo.yml
```

`sigma-cli` usa pySigma para interpretar la regla y un backend para generar la consulta. En SSH, una correlación cuenta cinco fallos por IP en cinco minutos; otra busca una secuencia de al menos tres fallos y un éxito para el mismo host, IP y usuario. No todos los backends soportan correlaciones encadenadas; aun cuando las soportan, verificá si agrupan por ventanas fijas o deslizantes y si reinician el conteo tras un éxito. CI comprueba que pySigma lea las reglas, resuelva sus referencias y que las etiquetas coincidan con los hallazgos de la muestra.

## Ver hallazgos en ATT&CK Navigator

```bash
sentinel report --navigator --file samples/auth.log --output layer.json
```

En [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), elegí **Open Existing Layer → Upload from local** y abrí `layer.json`. El puntaje es la cantidad de hallazgos por técnica, no su gravedad: la muestra marca cinco hallazgos en cuatro técnicas. El export no contiene líneas crudas, IPs ni usuarios. Si incluís la auditoría, sus hallazgos indican qué técnicas podría facilitar una configuración débil, no que se hayan ejecutado.

## Cómo se construye la demo de Pages

`samples/build_demo.sh` combina `samples/auth.log` con los 12 controles sobre una copia temporal de `samples/rootfs`. El script aplica los permisos de la muestra en esa copia porque Git no conserva bits como SUID, ni permisos de escritura para otros. La auditoría lee archivos de la copia y usa salidas sintéticas de comandos para representar la configuración efectiva de SSH, nftables y APT; no ejecuta esos comandos en el host de CI ni requiere root.

La tabla muestra la severidad, técnica MITRE y motivo de cada estado; el gráfico resume 7 aprobados, 4 fallos y 1 omitido. El control de `/tmp` queda en `skip`: el archivo `fstab` muestra la configuración prevista, pero sin una salida de `findmnt` no se sabe cómo está montado en ejecución.

La demo incluye una captura de Navigator y genera una capa descargable con los hallazgos de autenticación de la muestra (sin los controles de auditoría).
