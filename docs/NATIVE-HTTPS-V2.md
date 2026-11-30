# Admisión nativa HTTPS de la candidata v2

**Decisión actual: pendiente de host.** El paquete de migración y el bundle
de medición tienen propósitos y SHA distintos. Este bundle usa el mismo
proxy v2 probado en la beta y el NGINX 1.30.8 del plan de benchmark.
El supervisor admite dos recibos confiables y verifica el elegido antes
de iniciar el runner. Conservar la revisión del supervisor junto al recibo.

| Campaña | SHA-256 de ELF Cauce (prefijo) | Plan (prefijo) | Archivo (prefijo) |
| --- | --- | --- | --- |
| Control 7d5f64e frente a NGINX | 23cd87c5bd36 | 0b597a12e9dc | c45b562478a2 |
| Candidata v2 frente a NGINX | bfef1fbea955 | 686c69e237b1 | f6c6ba0c9ff4 |

[Identidades completas del control](../bench/program/fixtures/native-https-pilot/beta-delivery-result.json)
· [Identidades completas v2](../bench/program/operations/request-id-v2/v2-delivery.json)

### Preparar y verificar en el checkout

Desde la raíz física del checkout preparado:

```bash
set -eu
py="$PWD/work/increment10/python/venv/bin/python"
export TMPDIR="$PWD/work/native-https-pilot/tmp"
d=bench/program/operations/request-id-v2
f=bench/program/fixtures/native-https-pilot
v=compatibility/evidence/linux-arm64-full-e2e/distribution/request-id-v2
bash "$v/verify-evaluation.sh"
elf="$(dirname "$(jq -er .archive "$v/result.json")")/extracted/cauce"
out=$("$py" -IB "$d/stage.py" "$elf")
ops=bench/program/operations/native-beta-ops.py
"$py" -IB "$ops" verify-archive --receipt "$d/v2-delivery.json" "$out/native-https-v2-arm64.tar"
mkdir "$out/extracted"
tar -xf "$out/native-https-v2-arm64.tar" -C "$out/extracted"
base_archive=$(jq -er .bundle.archive "$f/beta-delivery-result.json")
"$py" -IB "$d/test_admission.py" "$(dirname "$base_archive")/extracted" "$out/extracted" "$f/beta-delivery-result.json"
```

La entrada es el tar congelado verificado. Se sustituyen el ELF y los dos
campos de identidad del plan en una copia nueva, y se regeneran manifiesto
y checksums. El resultado debe reproducir el recibo v2 byte por byte.
Las cuatro bibliotecas de ejecución, configuración, generación y análisis
se conservan junto al resto de archivos del protocolo. Para volver al
control, elegir su tar original, su recibo y un directorio independiente.

### En el host autorizado

Entregar en privado el tar elegido, su recibo y `native-beta-ops.py`.
Reservar Ubuntu Linux ARM64 bare metal dedicado, CPU 0–11 y sus hermanos
SMT, un core adicional para housekeeping y cgroup v2 de CPU y memoria
delegado al usuario. El proxy usa CPU 0, el generador 8, el origen 10 y el
controlador 11. Cada celda limita la memoria a 512 MiB y swap a cero.
Requiere al menos 2 GiB de memoria disponible. Para piloto reservar
16 GiB libres y 25 minutos después de preflight; para campaña, 25 GiB y
245 minutos. Comprobar de nuevo por campaña, incluido margen de exportación
privada y cierre. En destino de exportación reservar el tamaño exportable
más 64 MiB y un piso libre de 15 GiB.

Con `private_dir` absoluto y las variables de delegación, reserva y ventana
confirmadas por el operador, ejecutar en Bash:

```bash
set -eu
umask 077
mode=campaign  # pilot si la ventana solo admite calibración
ops="$private_dir/native-beta-ops.py"
receipt="$private_dir/v2-delivery.json"
tarfile="$private_dir/native-https-v2-arm64.tar"
bundle="$private_dir/v2-extracted"
python3 -IB "$ops" verify-archive --receipt "$receipt" "$tarfile"
mkdir "$bundle"
tar --no-same-owner -xf "$tarfile" -C "$bundle"
args=(--bundle "$bundle" --receipt "$receipt" --parent "${parent:?}" --reserved-cpus "${reserved_cpus:?}"
      --confirm-reservation --window-end "${window_end_utc:?}" --mode "$mode")
python3 -IB "$ops" run "${args[@]}" --name v2-admission-01 --prepare-only
# Tras revisar admisión, costo, reserva efectiva, ventana restante y cierre independiente:
python3 -IB "$ops" run "${args[@]}" --name v2-run-01
python3 -IB "$ops" export "$bundle/work/v2-run-01" "$private_dir/v2-run-01.tar"
```

Verificar en destino con `verify-export ARCHIVO --sha256 HASH` usando el
digest devuelto por export. Para la campaña del control seguir el
[procedimiento original](NATIVE-HTTPS-BETA-OPERATIONS.md) en otra ventana
y otro árbol. El reportador de cada bundle rechaza resultados del otro
plan. Cada campaña puntúa siete pares alternados contra su propio NGINX,
con sus controles de capacidad, tasas comunes y SLO. Una diferencia entre
dos informes de campañas independientes no identifica un efecto pareado
v2/control. El diagnóstico local v2/control midió asignaciones; cualquier
atribución nativa directa requiere un experimento v2/control diseñado
antes de medir. Un piloto aporta calibración.

No se verificaron asignación física, CPU exclusivas, cgroups ni cierre
independiente en un host nativo. La vía AWS sigue bloqueada por la
restricción de Organizations ya documentada.
[Pruebas offline](../bench/program/operations/request-id-v2/admission-result.json)
