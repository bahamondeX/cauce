# Operación y contingencias de la beta HTTPS nativa

La capa operativa vive fuera del tar de la beta. Usa el artefacto
`7d5f64e` y el protocolo fijados en `122d862`. La calibración,
los umbrales, la escalera y el reportador pertenecen al
[runbook congelado](NATIVE-HTTPS-BETA.md). Transportar por separado
`bench/program/operations/native-beta-ops.py` y el recibo
`beta-delivery-result.json`, desde una revisión conocida del checkout.

## Admisión del host

- **Hardware.** Ubuntu Linux ARM64 bare metal. Confirmar hardware
  físico y reserva exclusiva con el operador del host. Los CPU 0–11
  del plan tienen que estar online, disponibles y en cores distintos.
  Reservar también sus hermanos SMT online. Dejar al menos un core
  físico completo para housekeeping y mantener IRQ, servicios y otros
  trabajos fuera de los cores reservados. El script lee la topología
  y el resultado de `systemd-detect-virt`. La exclusividad efectiva
  sigue siendo una comprobación del operador.
- **Identidad y herramientas.** Verificar el tar antes de extraer.
  El supervisor vuelve a cotejar manifiesto, lista de hashes,
  plan y archivos del tar extraído. Comprobar Python 3.11+, glibc
  ARM64, OpenSSL, `sha256sum`, `taskset`, `lscpu`, `ps` y
  `systemd-detect-virt`. Los ELF de origen y generador vienen en el
  bundle. El preflight preexistente comprueba NGINX, Node, afinidad
  por rol y resolución local. Se consulta `capabilities` de Cauce
  como prueba de carga del ELF. El cargador glibc lista las
  dependencias del generador antes de iniciarlo.
- **Cgroup.** El administrador del host entrega una delegación v2
  exclusiva habilitada para CPU y memoria. El shell del operador
  vive en una hoja separada del padre vacío de los proxies. Para
  la migración de PID entre hojas, ambas deben compartir el
  ancestro delegado que permite la escritura exigida en
  `cgroup.procs`. El operador ejecuta el flujo como usuario común.
  El supervisor comprueba estado de dominio, subtree vacío,
  CPU 0 elegible, CPU y memoria sin topes del padre y ancestros,
  y registra swap. Reutiliza el helper del runner para crear
  un hijo temporal con `cpu.max=max 100000`, 512 MiB y swap 0.
  Un proceso sin red entra con `cgroup-exec.py`, verifica su grupo
  y afinidad 0, sale y deja el hijo vacío para su retirada.
  La delegación real queda probada solo al pasar ese recorrido
  en el host definitivo.

  Una disposición verificable bajo el mismo ancestro delegado es
  `delegación/operador` para el shell y `delegación/benchmark` para
  `parent`. El administrador aporta la delegación de la unidad y
  habilita sus controladores por el procedimiento del host. Entrega
  la ruta de `parent` y la reserva CPU. El usuario confirma su hoja
  con `cat /proc/self/cgroup` y ejecuta `--prepare-only` como prueba
  efectiva de escritura del hijo y colocación, sin privilegios de
  administrador.
- **Margen antes de arrancar.** Disponibilidad de memoria del host
  de al menos 2 GiB. Disco libre mínimo de 16 GiB para el piloto y
  25 GiB para campaña, medido en `work/` del bundle. El runner
  comprueba el piso de 15 GiB antes de cada celda. Para guardar una
  copia privada, el destino necesita los bytes exportables más
  64 MiB de margen de tar y 15 GiB de piso.
- **Ventana.** Completar el preflight antes de contar el margen de
  arranque. Deben quedar 25 min para piloto (20 + 5 de limpieza)
  o 245 min para campaña (240 + 5). El piloto solo programa 220 s
  de tráfico. El peor calendario de campaña programa 3 h 03 min
  de tráfico, incluido su propio piloto. El resto del presupuesto
  cubre arranques, auditoría y preflight del runner. Verificar
  también tiempo de copia privada y disponibilidad del operador.

## Orden de ejecución

En un host autorizado, con rutas y reserva entregadas por su operador:

```bash
umask 077
py=$(command -v python3)
ops="$private_dir/native-beta-ops.py"
receipt="$private_dir/beta-delivery-result.json"
archive="$private_dir/native-https-beta-arm64.tar"
bundle="$private_dir/https-beta-extracted"
"$py" -IB "$ops" verify-archive --receipt "$receipt" "$archive"
mkdir "$bundle"
tar --no-same-owner -xf "$archive" -C "$bundle"
```

Exportar `parent`, `reserved_cpus` y `window_end_utc` según el
host y la ventana confirmados. Fecha UTC estricta con `Z` o
`+00:00`. Usar el mismo `mode` al preparar y al ejecutar.

```bash
mode=pilot
"$py" -IB "$ops" run --bundle "$bundle" --receipt "$receipt" \
  --parent "$parent" --reserved-cpus "$reserved_cpus" --confirm-reservation \
  --window-end "$window_end_utc" --mode "$mode" --name admission-01 --prepare-only

# Arranque deliberado tras revisar la admisión y la ventana.
"$py" -IB "$ops" run --bundle "$bundle" --receipt "$receipt" \
  --parent "$parent" --reserved-cpus "$reserved_cpus" --confirm-reservation \
  --window-end "$window_end_utc" --mode "$mode" --name pilot-01
```

Para la campaña, cambiar a `mode=campaign`, usar nombres nuevos y
obtener la ventana de 245 min. La invocación de campaña ejecuta su
propio piloto antes de medir pares. Un piloto anterior sirve como
diagnóstico de preparación. El supervisor vuelve a comprobar
integridad, grupo, topología y margen de disco antes de iniciar.
`--prepare-only` ejecuta los controles del host y el hijo de prueba.
Los listeners se inspeccionan por `/proc/net/tcp{,6}` sin abrir puertos.

## Interrupción y teardown

El supervisor registra el PID y estado en `ops.json`, y conserva
stdout/stderr, controles y archivos crudos bajo la carpeta del
intento. El plazo monotónico y SIGINT/SIGTERM llevan a SIGTERM del
runner. Se concede hasta 90 s para desenrollar sus contextos y
guardar el informe parcial. Después se contiene exclusivamente el
grupo de procesos creado para ese intento. El supervisor confirma
grupo de procesos vacío, padre cgroup vacío y puertos de fixture
libres. Si queda una incidencia, registra los nombres y retiene la
clasificación comercial. Revisar los hijos residuales individualmente
en el host y retirar únicamente hijos vacíos identificados como
propios del intento. Preservar la evidencia original.

Si se perdió el supervisor de forma abrupta, ejecutar
`"$py" -IB "$ops" recover "$bundle/work/pilot-01"` en el mismo
host tras comprobar que el intento terminó. Requiere el PID grabado,
grupo ausente y subtree desocupado. La recuperación clasifica los
archivos como parciales. Si falta el PID o el host no permite
comprobar el registro, conservar el directorio privado para revisión
manual. Los tests cubren interrupción controlada y recuperación de
metadatos, con almacenamiento local de fixture.

## Custodia y decisión

```bash
"$py" -IB "$ops" export "$bundle/work/pilot-01" "$private_dir/pilot-01.tar"
# En el destino privado, con el SHA-256 recibido por el canal autorizado:
"$py" -IB "$ops" verify-export "$private_dir/pilot-01.tar" --sha256 "$expected_sha256"
mkdir "$private_dir/pilot-01-review"
tar --no-same-owner -xf "$private_dir/pilot-01.tar" -C "$private_dir/pilot-01-review"
```

El tar privado usa una lista de archivos permitidos, conserva
ofertas y snapshots parciales, incluye los dos PEM públicos y
excluye las claves, los demás archivos del generador de certificados
y la línea de arranque del kernel. La extracción conserva
`measurement/` para auditar con `beta-report.py` del bundle fijado.
El manifiesto de exportación y el SHA-256 exterior permiten cotejar
el transporte. Los archivos `.partial` del exportador indican un
empaquetado sin finalizar.

- **Candidato a revisión comercial.** Integridad y host válidos,
  piloto aprobado en esa campaña, siete pares válidos, controles
  válidos y salida limpia con teardown comprobado. Contrastar
  `ops.json` con la auditoría regenerada por `beta-report.py`.
  Revisar por métrica los empates, inconclusos, ausencias y
  diferencias según el plan fijo.
- **Solo piloto.** Calibración válida con identidad y teardown.
  Conserva su alcance de 100 solicitudes/s.
- **Interrumpido o resultado inválido.** Plazo agotado, señal,
  proceso residual, fallo de control, evidencia incompleta o
  identidad distinta. Conservar el diagnóstico con estado explícito.
  Si se autoriza otro intento, usar un directorio y ventana nuevos.

La comprobación local verificó el tar exacto y sus 198 entradas,
y ejecutó 13 casos con sysfs, cgroups y procesos sintéticos.
La Mac quedó fuera de admisión. El preflight completo, colocación
del hijo real, conexión y campaña esperan el host autorizado.
