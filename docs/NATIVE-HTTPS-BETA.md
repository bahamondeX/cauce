# Campaña HTTPS de la beta Full Linux ARM64

El experimento compara el ELF Full de la [beta local](../compatibility/evidence/linux-arm64-full-e2e/distribution/BETA.md),
fuente `7d5f64e`, con NGINX OSS 1.30.8 a través del wrapper original
de Milestone 13. Ambos usan el generador Rust, Node y el origen HTTP
sintético fijados en [el plan](../bench/program/fixtures/native-https-pilot/beta-plan.json).
El bundle de la beta vive junto al [piloto histórico](NATIVE-HTTPS-PILOT-INPUTS.md)
y conserva sus insumos originales.

## Transporte y preparación offline

Desde la raíz física del checkout con los artefactos preparados:

```bash
test "$(pwd -P)" = "$(git rev-parse --show-toplevel)"
export TMPDIR="$PWD/work/native-https-pilot"
mkdir -p "$TMPDIR"
"$PWD/work/increment10/python/venv/bin/python" -IB \
  "$PWD/bench/program/fixtures/native-https-pilot/bundle.py" --beta \
  "$PWD/work/arm64-full-e2e/distribution.DMP0lQ/full/linux_arm64/cauce"
```

El tar contiene los ELF, el cargador y las bibliotecas de NGINX,
scripts de biblioteca estándar de Python, pruebas, manifiesto y
checksums. La preparación extrae y verifica inventario, hashes,
enlaces y permisos de ejecución. El tar carece de claves privadas.
Verificar su SHA-256 contra el recibo en destino antes de extraer
en un directorio dedicado. Desde esa raíz, ejecutar `sha256sum -c SHA256SUMS`.

Requisitos del host: Linux ARM64 nativo y dedicado, glibc y las
bibliotecas de sistema compatibles con los ELF, Python 3.11+,
OpenSSL, utilidades de shell, `taskset`, `lscpu` y cgroup v2.
Node, el generador y las dependencias de NGINX vienen en el tar.
Bastan las herramientas de sistema y los insumos del tar.
Verificar que `localhost` se resuelve desde archivos a loopback y
que los puertos TCP 18000, 18001, 18443 y 19090 están libres.
El preflight verifica los 12 roles CPU del método histórico. Se usan
los cores 0, 8, 10 y 11 para proxy, generador, origen y controlador
de medición, respectivamente. Reservar cores físicos disjuntos y
sin actividad ajena. Anotar virtualización y confirmar ejecución
ARM64 sin emulación. Un preflight de archivos y afinidad no certifica
por sí solo esa reserva ni la arquitectura física.

Usar un padre cgroup v2 ya delegado al operador, con controladores
CPU/memoria habilitados y sin cuota de CPU ni tope de memoria en sus
ancestros o en el grupo del operador. El runner crea un hijo vacío
por celda, aplica `cpu.max=max 100000` con afinidad a una CPU,
`memory.max=536870912` y `memory.swap.max=0`, y quita únicamente
el hijo que creó tras su uso. El padre y su delegación se preparan
por la vía operativa autorizada. El runner no cambia sus permisos
ni controladores. Reservar 25 GiB libres antes de la campaña
para mantener el piso de 15 GiB durante la captura de ofertas.

### Comprobaciones locales

El recibo registra la extracción y la comprobación estática en la
imagen ARM64 fijada, incluida la negativa de elegibilidad local.
Para reproducir desde el checkout, pasar la ruta extraída que indica
el preparador:

```bash
bash "$PWD/bench/program/fixtures/native-https-pilot/beta-static-check.sh" \
  "$bundle" --wire
```

`--wire` ejecuta dos GET de loopback por motor y verifica el mismo
control de TLS y reúso del piloto. El contenedor usa `--network none`.
El generador y los cgroups quedan fuera de esta comprobación.
El primer control encontró que el render histórico permitía que
OpenSSL emitiera un ticket TLS 1.3 en NGINX. El render beta fija
`ssl_conf_command NumTickets 0` junto con la política histórica.
El control volvió a pasar con los mismos ELF. El cambio queda fijado
en el [recibo de render beta](../bench/program/fixtures/native-https-pilot/beta-expected-render.json).

## Procedimiento único en el host autorizado

```bash
root=$(pwd -P)
py=$(command -v python3)
fixture="$root/bench/program/fixtures/native-https-pilot"
parent=${CAUCE_BENCH_CGROUP_PARENT:?exportar el cgroup ya delegado}
sha256sum -c SHA256SUMS
"$py" -IB "$fixture/beta-run.py" "$root/work/preflight-01" \
  --cgroup-parent "$parent" --mode preflight
```

`preflight` verifica manifiesto, versiones, host, afinidad, resolución
local y delegación aparente. Solo prepara evidencia. Si el operador
confirma hardware, reserva de CPU y autorización de la ventana, elegir
`--mode pilot` para una calibración aislada, o ejecutar el siguiente
comando para calibrar y continuar en la misma ventana. Cada modalidad
escribe en una ruta nueva.

```bash
results="$root/work/https-beta-01"
"$py" -IB "$fixture/beta-run.py" "$results" \
  --cgroup-parent "$parent" --mode campaign --attest-native-dedicated
"$py" -IB "$fixture/beta-report.py" "$results"
"$py" -IB "$fixture/beta-report.py" "$results" --markdown
```

Lanzar el controlador con acceso a todos los roles CPU.
El runner lo fija al CPU 11 tras el preflight.

El runner usa el comprobador estático de render, el verificador Cauce
o `nginx -t`, el mismo certificado sintético, un origen limpio de
loopback y el ejecutor de ofertas de `capacity.py`. Antes de medir,
hace dos GET en la misma conexión HTTP/1.1, verifica CA/nombre, TLS 1.3,
`TLS_AES_128_GCM_SHA256`, HTTP 200 y 1024 bytes de `x`. El origen
corrobora el reúso aguas arriba. Ambos desactivan tickets/resumption
y logs de acceso. Solo la negociación HTTPS frontal se cifra.
El piloto ejecuta 100 ofertas/s y calibra el método. No aporta una
fila de capacidad. El piloto usa unos cuatro minutos de tráfico
más arranque, auditoría y preflight. Reservar 20 minutos para el
piloto solo. La campaña completa programa como máximo 100 celdas
incluyendo el piloto, unas 3 h 03 min de tráfico. Reservar 4 h para
arranques, auditoría y postflight.

## Plan fijado antes de medir

- **Carga.** GET /echo, un origen, un worker, HTTP/1.1 persistente,
  32 solicitudes concurrentes como máximo en el generador, cola de 64,
  sin caché ni reintentos configurados. Escalera de 100, 250, 500,
  1000, 2000, 4000 y 8000 ofertas/s. Tasas comunes para comparación
  al mismo ritmo de 100 y 500/s. Tras 500/s se cierra la escalera
  de un motor al primer incumplimiento observado del SLO.
- **Repeticiones.** Siete pares fijos. Orden Cauce→NGINX, luego
  NGINX→Cauce, alternado por par y conservado por tasa dentro del par.
  Cada celda tiene un proxy, un origen y un cgroup nuevos. Calendario
  de 10 s de calentamiento + 60 s de medida objetivo. Cada control
  directo antes y después usa el doble de la tasa, con 10 s de
  calentamiento + 10 s de medida. El control comparte generador y
  origen con la celda. Los conteos del origen se guardan por fase.
- **SLO.** p99 ≤ 20 ms, p99.9 ≤ 100 ms desde la oferta programada,
  goodput dentro de ventana ≥ 99% de la tasa ofrecida, cero errores
  y p99 de jitter del generador ≤ 10 ms. La escalera estima goodput
  sostenible durante ventanas de 60 s. La menor tasa adyacente que
  falla y la mayor tasa que pasa definen el intervalo observado.
  Pasar la última tasa solo da un límite inferior. Una secuencia
  no monótona queda inconclusa.
- **Validez.** Un control directo fallido, pérdida de calentamiento,
  ofertas faltantes o duplicadas, cola o scheduler del generador
  saturados, configuración o wire divergente, pertenencia incorrecta,
  grupo reutilizado, presión contra el límite de memoria, OOM,
  estrangulamiento o CPU steal invalidan el par. El runner para
  ante un fallo que impida atribuir la comparación y guarda el
  diagnóstico. Una respuesta o latencia fuera del SLO medido se
  registra bajo su propia categoría cuando los controles califican.
  Sin siete pares válidos y piloto aprobado se retienen los ganadores.
- **Métricas.** Goodput por segundo a la mayor tasa sostenida bajo SLO.
  Por tasa común, p50/p95/p99/p99.9 en ns, CPU cgroup en µs por éxito,
  pico de memoria cgroup de la celda en bytes y fracción de ofertas
  con error. La ventana de CPU está delimitada por los marcadores
  del generador. El pico cubre toda la vida de un hijo de cgroup
  nuevo. Latencia, CPU y memoria se comparan cuando ambos cumplen
  el SLO a la tasa común. Los errores se conservan en toda celda
  válida.
- **Agregación.** Medianas por motor y de deltas dentro de cada par.
  Victoria descriptiva si los siete deltas favorecen al mismo motor
  por más del 2% del mayor valor del par. Para la fracción de errores,
  margen absoluto de 0.02 puntos porcentuales. Capacidad también
  exige intervalos separados de la escalera en los siete pares.
  Todos los deltas dentro del margen son empate, incluso 0 a 0
  errores. Signos mezclados o intervalos solapados dan inconcluso.
  Una muestra ausente queda sin veredicto. La tabla no estima
  significancia inferencial ni generaliza a otros entornos.

Las implementaciones tienen diferencias de admisión, timeouts y
duración de conexiones. Cauce limita solicitudes globales y fija
un plazo total; NGINX aplica el límite por cliente y timeouts de
E/S. Cauce usa runtime Tokio de un worker y pool compacto. NGINX
usa su event loop y keepalive upstream propio. Se mantienen los
mismos límites de carga, TLS, tamaño de respuesta, reutilización
observada y presupuesto de CPU/memoria. Se guardan las
configuraciones efectivas, los errores y los conteos de conexiones
del origen para interpretar cualquier diferencia. El resultado aplica
solo a este caso.

El directorio de resultados conserva capturas de cgroup y host,
especificaciones, ofertas crudas y cálculos, junto con `report.json`
y `report.md`. El reportador verifica los hashes de configuración,
reconstruye el cálculo desde las ofertas y audita los dos extremos
de cada celda. La tabla y los motivos de invalidez se regeneran con
`beta-report.py`. Para transportar evidencia, copiar los PEM públicos
`ca.pem` y `leaf.pem`, y excluir las claves privadas sintéticas.
