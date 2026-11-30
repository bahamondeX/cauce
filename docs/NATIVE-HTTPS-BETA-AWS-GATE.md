# Puerta AWS para la beta HTTPS nativa

**NO-GO.** AWS MCP devolvió `Authentication required` al intentar las
lecturas de solo lectura en `us-east-1`. La cuota efectiva de 64 vCPU
Standard Spot fue comunicada por el operador. Esta sesión carece de
confirmación de la cuota, el uso, las zonas ofrecidas, los precios y
la ruta de acceso. No se renovó la autenticación. No hubo lanzamiento,
cambios de infraestructura ni transferencias.

Se conserva `c6g.metal` y el bundle Full de `7d5f64e`, SHA-256
`c45b562478a21e48a3058d841d1bec2195a64161922d6100c6acf375d1066096`.
Usar el [procedimiento operativo y de custodia](NATIVE-HTTPS-BETA-OPERATIONS.md).

## 1. Resolver las lecturas pendientes

Ejecutar en una sesión ya autorizada y conservar hora UTC, región y
resultado de cada consulta. Resolver permisos o autenticación por el
canal del operador antes de avanzar.

| Verificación | Operación pendiente y condición |
| --- | --- |
| Oferta por zona | EC2 `DescribeInstanceTypeOfferings`, filtro `c6g.metal`, `LocationType=availability-zone`. Cruzar con las zonas habilitadas y las subredes existentes. Registrar el ID físico de AZ y el nombre de AZ de la cuenta. |
| Precio por zona | EC2 `DescribeSpotPriceHistory`, `c6g.metal`, `Linux/UNIX`. Registrar el precio más reciente y su timestamp para cada zona ofrecida. El precio es una observación y puede cambiar durante la ventana. |
| Cuota y demanda | Service Quotas `GetServiceQuota`, EC2 `L-34B43A08`. Contrastar AWS/Usage y su timestamp con `DescribeInstances` para Spot y `DescribeSpotInstanceRequests` para solicitudes abiertas/activas. Revisar paginación y evitar duplicar solicitudes ya asignadas. Confirmar vCPU de `c6g.metal` con `DescribeInstanceTypes`. Una serie vacía o atrasada deja uso sin confirmar. Reservar toda la cuota requerida antes del intento, incluyendo cualquier demanda concurrente. |
| Acceso y costos asociados | `DescribeInstanceConnectEndpoints` y SSM `DescribeInstanceInformation` quedaron sin resultado. Revisar además AMI Ubuntu ARM64, subred, rutas, grupos existentes, identidad operadora y precios de almacenamiento, IP y transporte para la ruta elegida. |

Oferta, precio y cuota se registran por separado. La capacidad
asignable permanece desconocida hasta que se atienda una solicitud.
La cuota comunicada no autoriza a probar capacidad mediante lanzamiento.

## 2. Elegir una sola ruta existente

- **SSH privado mediante EC2 Instance Connect Endpoint existente.**
  Confirmar endpoint operativo y alcance hasta la subred, puerto SSH
  y reglas existentes, host key y autenticación SSH autorizada.
  Verificar permisos de túnel y, si aplica, envío de clave efímera.
- **SSH sobre Session Manager mediante endpoints privados existentes.**
  Confirmar AMI con agente operativo, perfil de instancia autorizado,
  conectividad a SSM, permisos de sesión y plugin local. Para copia
  sobre el túnel, confirmar también sshd, usuario y autenticación del
  sistema operativo. Una sesión interactiva por sí sola no acredita
  la ruta de copia.

Ninguna ruta quedó verificada. Elegir una con ida y vuelta privada
para el tar y los resultados. Si requiere una modificación de IAM,
red o grupos, detener este intento. Antes del lanzamiento futuro,
verificar también permisos para crear **solo** el intento aprobado
con sus etiquetas, consultar estado, cancelar la solicitud y terminar
la instancia. Si hay perfil de instancia, confirmar `iam:PassRole`
acotado al perfil requerido. La ruta de control para terminar y
conciliar debe funcionar aun si el acceso al huésped falla.

## 3. Presupuesto y decisión después del preflight

Límite total **US$5**. Antes de autorizar el intento, anotar un techo
en dólares para almacenamiento EBS (incluidos extras de rendimiento
si aplican), IP, ruta privada, transferencia en ambos sentidos y
cualquier recurso cobrable que persista. Anotar también tiempos
máximos de boot, acceso, copia, preflight, exportación y teardown.
Aplicar unidad de facturación y mínimos del servicio. Los rubros
sin cota impiden iniciar.

```text
tope_horario_spot = (5 - costo_no_compute_max - reserva) / horas_compute_max
saldo_tras_preflight = 5 - costo_ya_incurrido_acotado - costo_restante_no_compute_max - reserva
minutos_restantes_compute = 60 × saldo_tras_preflight / tope_horario_spot
```

Usar un precio máximo Spot explícito, redondeado hacia abajo, y
un plazo de terminación que deje la reserva intacta. El máximo
horario limita precio, no gasto total. Se necesita un operador
capaz de verificar la terminación antes del plazo. Tras el preflight
solo cabe piloto si quedan **25 minutos**, o campaña si quedan
**245 minutos**, tanto de ventana como de cómputo presupuestado.
Reservar además el tiempo de exportación y cualquier limpieza que
quede fuera de esas ventanas. Si ni el piloto cabe, terminar y
conservar el diagnóstico. Usar los límites de disco y CPU del
procedimiento operativo.

## 4. Un solo intento futuro, con conciliación

1. Obtener autorización separada. Fijar AMI, zona/subred, ruta,
   volumen con `DeleteOnTermination`, precio máximo y hora tope.
   Guardar JSON de parámetros, un `ClientToken` único y una etiqueta
   única de intento para instancia y volumen. Preparar una solicitud
   Spot de una sola instancia, de tipo one-time. Sin fallback
   automático a On-Demand.
2. Si la respuesta se pierde, conciliar por token y etiqueta en
   EC2 y revisar solicitudes Spot antes de repetir. Repetir solo
   con **el mismo token y los mismos parámetros en la misma AZ**.
   La idempotencia zonal no protege un cambio de AZ. Si no se puede
   determinar el estado, no abrir otro intento. Cualquier otra AZ
   requiere conciliación completa y autorización separada.
3. En el cierre, comprobar por separado la **solicitud** Spot.
   Cancelar una solicitud aún pendiente y verificar su estado
   terminal. Buscar una posible asignación tardía al conciliar.
   Cancelación y terminación son operaciones distintas.
4. Comprobar la **instancia**. Si existe, recopilar la evidencia
   disponible dentro del presupuesto, terminarla y verificar estado
   `terminated`. Si peligra el plazo, priorizar terminación.
5. Comprobar **limpieza**. Revisar volumen, snapshots si se crearon,
   IP, ENI y cualquier recurso etiquetado, cotejando sus IDs con
   el intento. Verificar volúmenes eliminados o registrar residuos y
   cargos. No intervenir en recursos preexistentes de la ruta.
   Registrar el costo final cuando la facturación lo refleje.

**Siguiente acción acotada.** Un operador con una sesión existente
y autorizada ejecuta el bloque de lecturas de la sección 1 y devuelve
los resultados, sin iniciar recursos. Solo entonces se puede elegir
una ruta y calcular si cabe el piloto con tope de US$5.

## Confirmación posterior al intento autorizado

El 28 de noviembre de 2026, Oscar autorizó un único intento Spot
`c6g.metal` con IP pública y SSH restringido a la IPv4 actual de su
Mac. Se volvió a consultar cuota, oferta, precio e intentos Spot
activos con AWS MCP. El conector devolvió `Authentication required`
sin resultados de API. La autorización de un intento queda sin
consumir. **NO-GO de ejecución.** No se probó capacidad. La
observación histórica de US$0.6694/h en `us-east-1f` sigue sin
revalidar. También quedan pendientes el uso efectivo de cuota, la
IPv4 de salida, los permisos, el presupuesto y el mecanismo
independiente de terminación.

La nueva ruta autorizada es SSH directo con clave temporal, una
regla exclusiva TCP/22 para la IPv4 verificada de la Mac en `/32`
y verificación de huella desde la consola de EC2. Los listeners
del benchmark siguen en loopback. Antes de lanzar hay que confirmar
el alcance de esta ruta, su costo y la capacidad de retirar los
recursos temporales, sin tocar grupos de producción. Las rutas
privadas anteriores quedan como referencias de la decisión previa.

El tar comprobado coincide con el SHA-256 fijado. El filesystem
local del checkout tenía 17,952,232 KiB disponibles al preflight,
unos 17.1 GiB. Sobre el piso de 15 GiB quedan unos 2.1 GiB antes
del margen del tar. Para certificar el destino privado se debe
medir allí el tamaño exportable y aplicar el margen del procedimiento.
La matriz pasó con 11 obligaciones y seis perfiles. No se ejecutó
piloto ni campaña. Todas las métricas comparativas quedan sin dato.
El costo incremental de este intento es US$0. Esta observación no
certifica el estado global de los recursos de la cuenta.

El siguiente paso es obtener una sesión AWS ya autorizada para
lecturas. Antes de usar el único intento, confirmar el presupuesto
completo y un mecanismo de terminación verificable que siga
funcionando si el chat o la SSH se interrumpen.

## Reanudación desde la Mac

**NO-GO de lanzamiento.** AWS CLI 2.40.3 devolvió la cuenta
terminada en 6271 con las credenciales existentes. No hizo falta
`aws login`. La sesión local permitió completar lecturas que el
conector no había devuelto.

- Service Quotas confirmó 64 vCPU Standard Spot. EC2 no mostró
  instancias Spot en los estados consultados ni solicitudes
  abiertas o activas. La serie AWS/Usage no devolvió muestras
  en las dos horas consultadas. El listado de EC2 es una
  observación puntual, sin reserva de cuota ni garantía de capacidad.
- EC2 devolvió oferta de `c6g.metal` ARM64 bare metal, 64 vCPU
  y los siguientes precios Spot Linux/UNIX en US$/h.

| AZ | Precio | Timestamp del precio en Lima, 28 nov 2026 |
| --- | ---: | --- |
| us-east-1f | 0.6694 | 08:00 |
| us-east-1c | 0.7747 | 08:00 |
| us-east-1a | 0.7764 | 09:00 |
| us-east-1d | 0.8317 | 06:00 |
| us-east-1b | 0.9155 | 10:00 |

- En `us-east-1f` (`use1-az5`) existe una subred por defecto con
  asignación pública y ruta activa a un internet gateway.
  Se observó la IPv4 de salida de la Mac y se omite del recibo.
  La AMI Ubuntu 24.04 ARM64 candidata es `ami-04512f58a86d569d1`,
  con EBS raíz de 8 GiB. Falta dimensionar el volumen para el
  preflight y confirmar permisos y huella SSH. El bundle vuelve a
  coincidir con el hash fijado. El filesystem local tenía
  17,654,580 KiB libres (~16.8 GiB), aún sin acreditar espacio
  de exportación para una corrida completa.
- El bloqueo decisivo es el cierre independiente. La simulación
  con el recurso predeterminado de IAM devolvió `explicitDeny`
  para `ec2:TerminateInstances` y
  `ec2:CancelSpotInstanceRequests` en los seis roles con
  principal de confianza de EventBridge Scheduler encontrados.
  Esa simulación no verifica permisos sobre recursos o etiquetas
  concretos. No se acreditó ningún mecanismo independiente de
  cierre ni se cerró el presupuesto total de US$5.

No se lanzó ninguna solicitud ni se creó ningún recurso en este
turno. El intento autorizado sigue disponible, con costo incremental
US$0. La siguiente decisión es identificar y autorizar un mecanismo
de cierre independiente y verificar sus permisos sobre el alcance
concreto. Solo después corresponde cerrar el presupuesto y el espacio,
volver a cotejar cuota y precio, y considerar el único intento en
`us-east-1f`.

## Ruta de cierre independiente evaluada en Systems Manager

**NO-GO.** La sesión existente de la Mac, cuenta terminada en
`6271`, permitió dos lecturas en `us-east-1`. SSM
`ListDocuments` con `Owner=Self` y `DocumentType=Automation`
devolvió una lista vacía. `DescribeDocument` devolvió
`AWS-TerminateEC2Instance`, propietario Amazon, activo, con
`InstanceId` y `AutomationAssumeRole`. El documento puede servir
cuando se conoce el ID. Quedaron sin acreditar un flujo de
conciliación por intento y su autoridad efectiva en esta cuenta.
[Documento de terminación](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-aws-terminateec2instance.html)

El cambio mínimo propuesto para aprobación separada es **un
runbook privado de SSM Automation, versionado, más un rol de
ejecución temporal del laboratorio**. El administrador de la
cuenta debe aprobar el documento y el rol, la delegación acotada
de `iam:PassRole` al rol exacto para Systems Manager, y la prueba
de cierre del intento. Los denies efectivos siguen aplicando.
Si los permisos necesarios siguen denegados, detener el intento.
[Roles de Automation](https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-setup-iam.html)

El runbook sería el dueño de la operación desde antes del
lanzamiento. El operador confirmaría su ID de ejecución, con
una sola combinación de AZ, parámetros de Spot one-time,
token idempotente y etiqueta única del laboratorio. El
documento debe conservar esa identidad antes de solicitar
`RunInstances`. Etiquetar en creación la solicitud Spot,
instancia, volumen y ENI. Ante respuesta ambigua, dirigir
el flujo a conciliación mediante el token de la instancia
y la etiqueta de la solicitud. Mantener la misma AZ y vedar
cualquier nuevo intento. `ValidUntil` en las opciones Spot
de `RunInstances` requiere solicitud persistente. Este
intento one-time depende de cancelación expresa.
[RunInstances](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html) · [Idempotencia](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html) · [Opciones Spot](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_SpotMarketOptions.html)

El flujo dormiría hasta una hora UTC fijada antes de lanzar.
La fase de cierre volvería a consultar por etiqueta y token,
cancelaría la solicitud pendiente, buscaría una adjudicación
tardía y terminaría la instancia identificada. La aceptación
exige evidencia distinta de la solicitud terminal, la instancia
terminada y los recursos retirados. La cancelación por sí sola
deja una instancia adjudicada en ejecución. Reservar margen
para retries y verificación dentro de US$5, y acordar un
operador de respaldo si la automatización reporta fallo.
[Espera de Automation](https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-sleep.html) · [Filtro de solicitudes Spot](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSpotInstanceRequests.html) · [Cancelación](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CancelSpotInstanceRequests.html)

El rol debe poder leer las operaciones de descubrimiento y
limitar las mutaciones a `us-east-1` y a recursos de ese intento.
Validar `CancelSpotInstanceRequests` contra los ARN de solicitud
Spot y `TerminateInstances` contra los ARN de instancia, con
la etiqueta exacta del laboratorio. Las operaciones de creación
deben exigir los parámetros y etiquetas revisados. Antes de
armar el único lanzamiento, validar el rol, la conciliación con
respuesta perdida y el cierre tras desconexión en el ámbito
aprobado. Este diseño queda sin desplegar y sin prueba en vivo.
[Autorización de acciones EC2](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)

Sin cambios en IAM, red, Scheduler o SSM en este turno. Sin
solicitud Spot, gasto ni datos nativos. El siguiente paso es
que Oscar y el administrador aprueben o descarten ese alcance
temporal antes de usar el único intento.

## Recibo offline del cierre por identidad de intento

Base `f85a43b`. El modelo de referencia y sus fixtures viven en
`bench/program/operations/`. No contienen un cliente AWS ni un
lanzador. Una ejecución privada y versionada de SSM Automation es
la candidata a ser dueña del plazo aunque se desconecte la Mac.

1. Antes del lanzamiento, fijar región `us-east-1`, AZ
   `us-east-1f`, token único, valor único de `CauceBenchmarkAttempt`,
   hora UTC de cierre y límite absoluto de reintentos. Confirmar
   que Automation registró la identidad y dejó armado el cierre.
   Solo entonces puede emitir un único lanzamiento Spot one-time
   con el mismo token y las etiquetas creadas junto con los recursos.
   El timeout de lanzamiento debe desembocar en conciliación.
2. Descubrir por región con `DescribeSpotInstanceRequests` y
   `DescribeInstances`. Completar paginación y cruzar etiqueta
   exacta, token de la instancia y AZ antes de actuar. La referencia
   de instancia de la solicitud complementa el descubrimiento.
   Si falta visibilidad o hay identidades contradictorias, escalar
   al operador de respaldo con la evidencia disponible.
3. Acotar las escrituras a los ARN del tipo correspondiente en
   cuenta y región y a `ec2:ResourceTag/CauceBenchmarkAttempt`
   con el valor exacto del intento. El acceso regional de lectura
   no confiere escrituras. Verificar el soporte efectivo de las
   condiciones y que permisos de otros flujos no amplíen el rol.
4. Cancelar la solicitud no terminal y terminar por separado la
   instancia comprobada, aunque se pierda la respuesta de
   cancelación. Seguir observando durante toda la ventana acotada
   para detectar adjudicaciones tardías. Exigir evidencia separada
   de estado terminal de la solicitud, estado `terminated` si hubo
   instancia y retirada de volumen, ENI y recursos auxiliares. Una
   consulta vacía o una ventana vencida sin confirmar esos estados
   deja el cierre pendiente y activa el respaldo.

El fixture reproduce visibilidad tardía, cancelación seguida de
adjudicación, error de cancelación con terminación independiente,
solicitud pendiente sin instancia, instancia visible antes que
la solicitud, colisiones y ausencia de testigos. El modelo exige
dos observaciones terminales al final de la ventana. Esto permite
probar la lógica con snapshots, pero no establece una cota de
consistencia de EC2. Los recursos auxiliares quedan para la
verificación operativa independiente del runbook.

```sh
mkdir -p work/spot-cleanup-tmp
TMPDIR="$PWD/work/spot-cleanup-tmp" /usr/local/bin/python3 -B -m unittest discover \
  -s "$PWD/bench/program/operations" -p 'test_*.py' -v
```

Resultado local esperado y comprobado: 7 casos nuevos y 13
regresiones operativas aprobados. **NO-GO** hasta que el operador
y el administrador aprueben el runbook privado y el rol temporal,
verifiquen los permisos de ejecución y PassRole exactos, las
lecturas paginadas y las escrituras condicionadas, y acrediten
cierre independiente y respaldo bajo desconexión. Faltan también
la ventana efectiva, espacio de exportación y costo total máximo
de US$5, incluidos Automation y sus reintentos, EC2, EBS, IPv4
y transferencia. Este recibo no acredita permisos, admisión,
capacidad, limpieza de recursos reales ni medición nativa.
