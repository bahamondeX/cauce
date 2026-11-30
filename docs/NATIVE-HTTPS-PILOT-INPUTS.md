# Insumos transportables del piloto HTTPS

El bundle histórico de Milestone 13 trae binarios y bibliotecas, pero
sus scripts no incluyen toda la preparación y auditoría del piloto
actual. Este paquete selecciona el Cauce Full ARM64 de `7a095a4`,
NGINX OSS 1.30.8 con su wrapper, cargador y bibliotecas, Node 24.11.1,
`cauce-load`, el origen sintético y el flujo de preparación, medición
y auditoría vigente. El manifiesto conserva los hashes por archivo
y los destinos de los enlaces de bibliotecas. La CA y las claves
sintéticas se generan en destino según el [runbook](NATIVE-HTTPS-PILOT.md).

## Preparación local sin tráfico

Desde la raíz del checkout, con el paquete Full y el bundle de
Milestone 13 ya presentes:

```sh
test "$(pwd -P)" = "$(git rev-parse --show-toplevel)"
export TMPDIR="$PWD/work/native-https-pilot"
mkdir -p "$TMPDIR"
"$PWD/work/increment10/python/venv/bin/python" -IB \
  "$PWD/bench/program/fixtures/native-https-pilot/bundle.py" \
  "$PWD/work/arm64-full-e2e/distribution.V4cD7C/full/linux_arm64/cauce"
```

El comando escribe un tar nuevo bajo `work/native-https-pilot/`,
lo extrae en un directorio nuevo y verifica inventario, hashes,
enlaces y modos ejecutables. Las pruebas locales usan archivos
sintéticos y ejecutan las comprobaciones estáticas de preflight,
postflight y del módulo de capacidad. El comando no inicia procesos
de proxy, origen, cliente HTTP ni generador.

## Recepción en el futuro host

Verificar el SHA-256 del tar con el recibo de origen antes de extraerlo.
Extraer en un directorio nuevo, entrar a la raíz extraída y ejecutar
`sha256sum -c SHA256SUMS`. `inputs.json` describe el conjunto
transportado. No se necesita Git en el host para el runbook del piloto.

El host debe aportar Linux ARM64 nativo, cargador glibc y bibliotecas
de sistema compatibles con los ELF que usan glibc, Python 3.11 o
posterior con biblioteca estándar, OpenSSL con las opciones del
runbook, Bash, herramientas de sistema como `taskset`, `lscpu`,
`sha256sum` y el cliente HTTPS para el control de arranque. Node y
el generador ARM64 vienen en el tar. La afinidad, los roles de CPU,
los dos cgroups v2 delegados, sus presupuestos y la ventana de
ejecución requieren verificación en el host. Este inventario no
certifica que el host esté listo ni produce un resultado de rendimiento.
