# Primer par piloto HTTPS nativo

Plan preparado en `970aee5`. El caso representa un gateway API con
terminación TLS 1.3, conexiones HTTP/1.1 persistentes y un origen
HTTP/1.1 de loopback. Un GET sin cuerpo devuelve 1 KiB de bytes
`x`. Se usa un worker, pooling compacto en Cauce, un upstream,
admisión de 32 solicitudes, cola del cliente de 64, sin caché ni
reintentos y logs de acceso apagados. El piloto usa **100 ofertas/s**
por motor. Los controles directos HTTP al mismo origen usan 200/s
y separan el margen del origen del costo TLS frontal.

## Identidades preparadas

- Cauce Full Linux ARM64 de `7a095a4`, SHA-256
  `e0e95809fddec62f9a37cd4e7cda4eee44beac49d22106566239a532525196c2`.
  [Recibo del paquete offline](../compatibility/evidence/linux-arm64-full-e2e/distribution/result.json)
- NGINX OSS 1.30.8 ARM64 del bundle Milestone 13, GCC 15.2.0 y
  OpenSSL 3.5.9. ELF SHA-256
  `90e76983696dae8879dbb66e72ce5200da1e340bc4de5f432bed2e53e2915c89`.
  Ejecutar `bin/nginx`, su wrapper con el cargador y bibliotecas
  adjuntos. Verificar todo el manifiesto, incluido el wrapper.
- Generador `bin/cauce-load` SHA-256
  `d776e8d626913bc1923a881b95a525334cf19233c357523276e1361cc4ffe70b`,
  Node 24.11.1 SHA-256
  `9189756f81aa0d5c706826f2a7763227a5abba0b5ca8c770096a25f35cf10e55`,
  y origen `bench/increment7/backend/server.mjs` SHA-256
  `9f2d7994207af790ead7d61843876dc336bbaa2b0618c269dd518640c64e005b`.

El bundle local está en `work/milestone-13/native-inputs/arm64`.
El Cauce del piloto viene del paquete offline citado. El Cauce que
acompaña el bundle histórico tiene su propia procedencia. El
[bundle local de transporte](NATIVE-HTTPS-PILOT-INPUTS.md) contiene
el subconjunto verificado y conserva los scripts y este runbook.

## Preflight y preparación

Desde la raíz física del bundle extraído. Usar un host Linux ARM64 dedicado que ejecute
instrucciones ARM64 sin emulación. Registrar `uname`, `lscpu`, ELF,
virtualización y confirmación del operador sobre la arquitectura física.
El preflight usa los doce roles existentes del runner ampliado. Para el
piloto se ocupan cuatro de esos roles, proxy CPU 0, generador 8, origen
10 y muestreador 11. Verificar afinidad efectiva, cores físicos distintos
sin hermanos SMT entre roles, cuota de ancestros y ausencia de presión
ajena. Si el host usa otra numeración, documentar el mapeo antes de
habilitar el piloto y la campaña.

```sh
root=$(pwd -P)
program="$root/bench/program"
bin="$root/bin"
cauce="$bin/cauce"
sha256sum -c SHA256SUMS
"$bin/nginx" -V
"$bin/node" --version
"${CAUCE_NATIVE_PYTHON:?}" -IB "$program/native-host-facts.py"
lscpu -e=CPU,CORE,SOCKET,NODE,ONLINE
```

Reservar dos cgroups v2 dedicados al proxy, vacíos y ya delegados al
usuario que ejecutará el piloto. Comprobar `cpu` y `memory` en los
controladores efectivos, y escritura para ese usuario en `cgroup.procs`,
`cpu.max` y `memory.max`. Registrar los límites aplicados y verificar
la pertenencia real en `/proc/PID/cgroup` tras el arranque. Usar el mismo
presupuesto en ambos grupos, una CPU efectiva sin estrangulamiento
adicional y 512 MiB de memoria, con el mismo tratamiento de swap.
Guardar `cpu.stat`, `memory.current`, `memory.peak`, `memory.events`,
`cpuset.cpus.effective` y PSI antes y después. `capacity.py` captura
`cpu.stat` en los límites de la ventana medida mediante el protocolo de
marcadores. El pico de cgroup abarca la vida de la celda. Registrar PMU
disponible por separado con `native-host-facts.py --hardware-events`
si el operador ya tiene acceso. Un evento indisponible queda como tal.

Desde la raíz extraída, generar una CA y una hoja sintéticas en un
directorio nuevo. Reutilizar los tres PEM en ambas celdas.

```sh
export TMPDIR="$root/work/native-https-pilot/tmp"
mkdir -p "$TMPDIR"
pem=$(mktemp -d "$TMPDIR/pem.XXXXXX")
(
  cd "$pem"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=pilot-ca' \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout ca-key.pem -out ca.pem
  openssl req -new -newkey rsa:2048 -nodes -subj '/CN=localhost' \
    -keyout leaf-key.pem -out leaf.csr
  printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > leaf.ext
  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca-key.pem -set_serial 1 \
    -days 1 -extfile leaf.ext -out leaf.pem
  openssl verify -CAfile ca.pem -verify_hostname localhost leaf.pem
)
cert="$pem/leaf.pem"
key="$pem/leaf-key.pem"
ca="$pem/ca.pem"
```

El render usa las plantillas de
[capacity-workload.py](../bench/program/capacity-workload.py) y
[telemetry.py](../bench/program/telemetry.py), más los parámetros TLS fijados.

```sh
export TMPDIR="$root/work/native-https-pilot/tmp"
mkdir -p "$TMPDIR"
"$CAUCE_NATIVE_PYTHON" -IB "$program/fixtures/native-https-pilot/prepare.py" \
  "$cell" "$cert" "$key" "$ca"
"$cauce" check "$cell/cauce.toml"
"$bin/nginx" -e stderr -t -p "$cell/" -c "$cell/nginx.conf"
sha256sum "$cell/cauce.toml" "$cell/nginx.conf" "$cell/target.json" "$cell/control.json" "$ca" "$cert"
```

## Auditoría estática de solo lectura

Preparar ambas celdas con `prepare.py`, usando los mismos tres PEM.
Ejecutar como el futuro usuario del piloto, antes de iniciar los
procesos. Los argumentos de grupo son dos hijos distintos del cgroup v2
ya delegado. El comando devuelve código 1 si falla algún control.

```sh
pilot="$program/fixtures/native-https-pilot"
"$CAUCE_NATIVE_PYTHON" -IB "$pilot/preflight.py" \
  "$cauce_cell" "$nginx_cell" "$cert" "$key" "$ca" "$cauce_group" "$nginx_group"
```

El [recibo de render esperado](../bench/program/fixtures/native-https-pilot/expected-render.json)
fija los cuatro archivos generados con rutas canónicas. El auditor
comprueba ese recibo y compara los archivos de ambas celdas con el
render esperado para sus rutas reales. Rechaza tanto la divergencia
entre configuraciones como el cambio idéntico en ambas celdas. La
comparación es byte a byte y cubre TLS, keepalive, logs, carga y los
límites declarados, incluido cualquier cambio de formato. Volver a
renderizar si se movieron las celdas.

El auditor lee los campos de CPU, memoria, swap y presión, y comprueba
los presupuestos y la escritura aparente con `os.access`. El chequeo
no escribe en cgroups ni abre sockets. Un resultado favorable limita
su alcance a los archivos observados y no confirma colocación,
delegación efectiva en arranque, hardware nativo ni negociación TLS.
Conservar los checks PEM y la verificación de arranque del runbook.

La imagen Linux local rechazó el cgroup de solo lectura y la ausencia
de dos hijos delegados. Su afinidad efectiva fue 0–3. Esto documenta
el entorno de laboratorio. [Salida local](../bench/program/fixtures/native-https-pilot/local-preflight.json)

```sh
export TMPDIR="$PWD/work/native-https-pilot/tmp"
mkdir -p "$TMPDIR"
python3 -IB "$PWD/bench/program/tests/test_native_https_preflight.py" -v
python3 -IB "$PWD/bench/program/tests/test_capacity.py"
```

Antes de cargar, comprobar por motor un GET con CA y hostname
verificados. Confirmar HTTP/1.1, TLS 1.3, `TLS_AES_128_GCM_SHA256`,
HTTP 200, 1024 bytes exactos, reutilización HTTP y resumption TLS
deshabilitada. Ambos usan el mismo certificado y el mismo origen en
claro. El proxy NGINX usa buffering y reintentos deshabilitados para
este flujo. Guardar los ajustes efectivos, revisar las diferencias de
envelopes y rechazar el par si entran en efecto de forma asimétrica.

## Comando del piloto, reservado para el host autorizado

Preparar un directorio nuevo, grupo delegado y origen limpio por motor.
El plan inicial fija Cauce y después NGINX. Mantener las mismas
direcciones locales y detener el proxy y origen de la primera celda
antes de iniciar la segunda. El origen existente escucha solo loopback.

```sh
env BENCH_BIND=127.0.0.1 PORT=18000 BENCH_STATS_PORT=18001 TLS=0 \
  taskset -c 10 "$bin/node" "$root/bench/increment7/backend/server.mjs"
```

Usar el comando correspondiente a cada celda. `group` es el cgroup
vacío del motor y `cauce` es la ruta absoluta al ELF verificado.
El PID capturado corresponde al proceso después de `exec`.

```sh
# Celda Cauce
(cd "$cell" && exec env TOKIO_WORKER_THREADS=1 CAUCE_POOL_STRATEGY=compact \
  CAUCE_TRANSPORT_DIAGNOSTICS=0 "$CAUCE_NATIVE_PYTHON" -IB \
  "$program/cgroup-exec.py" "$group" taskset -c 0 "$cauce" "$cell/cauce.toml") \
  >"$cell/proxy.log" 2>&1 &
proxy_pid=$!

# Celda NGINX, después de terminar la anterior
(cd "$cell" && exec "$CAUCE_NATIVE_PYTHON" -IB "$program/cgroup-exec.py" \
  "$group" taskset -c 0 "$bin/nginx" -e stderr -p "$cell/" -c "$cell/nginx.conf") \
  >"$cell/proxy.log" 2>&1 &
proxy_pid=$!
```

Con el PID del proxy y el grupo comprobados, ejecutar el [runner
existente](../bench/program/capacity.py) una vez por celda. Capturar el
estado justo antes del runner y al terminar, mientras el proxy y el
grupo siguen activos. Usar un directorio nuevo para cada medición.

```sh
printf '%s\n' "$proxy_pid" >"$cell/proxy.pid"
capture_cgroup() {
  local snapshot="$cell/$1"
  mkdir "$snapshot" &&
    cat "$group/cpu.stat" >"$snapshot/cpu.stat" &&
    cat "$group/memory.events" >"$snapshot/memory.events" &&
    cat "$group/cgroup.procs" >"$snapshot/cgroup.procs" &&
    cat "/proc/$proxy_pid/cgroup" >"$snapshot/proxy.cgroup"
}
capture_cgroup before || exit 1
measurement_status=0
taskset -c 11 "$CAUCE_NATIVE_PYTHON" -IB "$program/capacity.py" "$bin/cauce-load" \
  "$cell/target.json" "$cell/control.json" "$cell/measurement" \
  --client-cpus 8 --sample-pid "$proxy_pid" --sample-cgroup "$group/cpu.stat" \
  --rates 100 --confirm-seconds 60 --p99-ms 20 --p999-ms 100 \
  --min-goodput 0.99 --max-error 0 || measurement_status=$?
capture_cgroup after || exit 1
printf '%s\n' "$measurement_status" >"$cell/measurement.exit"
```

Con las dos capturas terminadas, ejecutar el auditor de solo lectura.
Fijar las rutas esperadas desde la configuración del piloto. La
expansión de abajo corresponde a un montaje en `/sys/fs/cgroup` sin
remapeo de namespace. Si hay remapeo, usar las rutas unificadas
previstas para el proxy según el setup.

```sh
"$CAUCE_NATIVE_PYTHON" -IB "$pilot/postflight.py" \
  "$cauce_cell" "$nginx_cell" \
  "${cauce_group#/sys/fs/cgroup}" "${nginx_group#/sys/fs/cgroup}" >"$cauce_cell/postflight.json"
```

El auditor devuelve 1 si faltan campos, retroceden contadores,
aumentan `nr_throttled`, `throttled_usec`, `oom` u `oom_kill`, o si
alguna captura no ubica exactamente el PID del proxy en el grupo
previsto. Los deltas cubren todo el runner y permiten revisar el
diagnóstico con los archivos crudos. Las dos capturas verifican
pertenencia en sus extremos. El SLO conserva su propio resultado
`CONFIRMED` y el par exige además que el auditor salga con 0.

Cada fase tiene 10 s de calentamiento. El runner ejecuta una rampa
de 10 s, confirma 60 s y rodea la medición con controles directos.
Guardar ofertas crudas, auditorías, configuración efectiva, contadores
del origen y cgroup y archivos de identidad. Comparar las celdas de
confirmación solo si ambas dan `CONFIRMED`. Invalidan el par un fallo de
control, ofertas ausentes o duplicadas, pérdida en calentamiento,
errores o rechazos, jitter p99 > 10 ms, goodput < 99 %, p99 > 20 ms,
p99.9 > 100 ms, divergencia de TLS/bytes/logs, contadores ausentes o
estrangulamiento/OOM/contaminación de CPU atribuibles al entorno.

## Decisiones y siguiente trabajo

El piloto comprueba el método a un punto. La campaña ampliada repite
en orden aleatorizado al menos siete pares válidos, añade rampas y
estabilidad, y usa hosts ARM64 y AMD64 comparables. El comando existente
`native-first-pass.py BIN RESULTS --proxy-cgroup-root PARENT` cubre la
campaña HTTP/1.1 en claro. Usar la variante HTTPS documentada aquí
para los pares TLS. El piloto carece de resultados de capacidad.

Localmente se verificaron 711 entradas del bundle, las identidades de
binarios y el render con `cauce check` y `nginx -t`. El preflight
Linux local devolvió afinidad 0–3, cgroup de solo lectura y
`isolation_passed=false`. No arrancaron proxy, origen ni carga. Se
necesita decidir un host ARM64 disponible con los roles y delegación,
el momento de ejecución y una ventana piloto de 20 minutos. El
tráfico programado ocupa unos 260 s para ambos motores, más arranque
y verificación. El staging
Docker oficial, cuya imagen base fijada falta localmente, sigue
siendo una decisión de release separada del piloto con ELF preparados.
Los insumos AMD64 del par ampliado requieren su propio bundle verificado.

La primera decisión operativa es reservar el host ARM64 nativo con
afinidad y grupos delegados, y asignarle la ventana de 20 minutos.
Verificar allí el bundle y las identidades fijadas arriba antes de
arrancar el primer proxy.

Desde el checkout, las pruebas del auditor usan solo capturas
sintéticas. Pasaron tres casos del auditor y nueve del runner.

```sh
export TMPDIR="$PWD/work/native-https-pilot/tmp"
mkdir -p "$TMPDIR"
python3 -IB "$PWD/bench/program/tests/test_native_https_postflight.py" -v
python3 -IB "$PWD/bench/program/tests/test_capacity.py"
```
