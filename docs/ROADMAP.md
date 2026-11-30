# Incrementos

## Hito 16C y beta local Full ARM64

La matriz por obligación vincula perfil, evidencia, responsable
técnico y criterio de cierre. La beta local Full tiene su propia
prueba de paquete. La cobertura funcional y los registros exactos
siguen avanzando según sus contratos. La prioridad de rendimiento
es ejecutar el piloto HTTPS con la beta fijada cuando haya un host
nativo elegible. [Matriz y bloqueos](../compatibility/evidence/linux-arm64-functional-matrix/REVALIDATION.md)

## Hito 16B.2

La entrada HTTP por sockets Unix conserva sesiones y permisos durante la
recarga. El módulo de acceso conserva las restricciones nativas y cuenta
con pruebas por directiva y de interacción. Memcached tiene un adaptador
de lectura acotado con once contratos de alcance verificado. La
revalidación de caché, los trailers del origen y los límites de cabeceras
CGI avanzaron con pruebas diferenciales. Sigue pendiente la calificación
competitiva en Linux dedicado. [Evidencia](../compatibility/evidence/milestone-16b2/README.md)

## Hito 16B

La política compilada de visibilidad del origen cubre Proxy, gRPC, FastCGI, uWSGI y SCGI. La revalidación explícita de caché comparte la selección de validadores en los cuatro adaptadores con caché. Las pruebas de lectura cubren respuestas progresivas completas y registran la diferencia de entrega parcial cuando el origen se detiene. Se conservaron las seis directivas calificadas y el módulo de GIF vacío. Hay 49 pruebas de registro con alcance limitado. Siguen pendientes el comportamiento completo de caché, los reintentos posteriores al envío, Memcached y la validación competitiva en hardware dedicado. [Evidencia](../compatibility/evidence/milestone-16b/README.md)

## Hito 16A.2

La calificación conserva las seis directivas y el módulo de GIF vacío.
Acceso, autorización, filtros de cabecera y sustitución pasaron sus
pruebas de interacción dentro del alcance registrado. La caché guarda la
representación del origen y los filtros producen la respuesta privada
después de recuperarla. SSI incluye un subconjunto de comandos y rutas
virtuales aprobadas. [Evidencia y diferencias](../compatibility/evidence/milestone-16a2/README.md)

## Hito 16A

`ngx_http_empty_gif_module` obtuvo la primera calificación de módulo completo con NGINX OSS 1.30.8. Las cinco directivas de keepalive volvieron a pasar en el mismo ejecutable. Se incorporaron políticas compiladas de índices, selección aleatoria y listados de directorios, y la herencia independiente de los campos de adición. Siguen abiertas las diferencias de seguridad de los listados y las familias de autorización, filtros de cabecera, sustitución y SSI. [Evidencia](../compatibility/evidence/milestone-16a/README.md)

## Hito 15

La recarga conserva sockets Stream y de correo, rota certificados y
mantiene las sesiones admitidas en su generación original. Se añadieron
circuitos pasivos TCP, uWSGI con TLS verificado, DNS-01 local y un
presupuesto global para capturas de subsolicitudes retenidas. La familia
HTTP de keepalive de socket cuenta con cinco registros calificados.
Quedan pendientes los sondeos activos Stream y de correo, SSI, el orden
de filtros y las mediciones competitivas en Linux dedicado.
[Ciclo de vida](LISTENER-LIFECYCLE.md) [Evidencia](../compatibility/evidence/milestone-15/README.md)

## Hito 14

La ejecución HTTP ya admite transiciones internas acotadas, autenticación compuesta, subsolicitudes, espejos e inclusiones antes y después de la respuesta. Quedan pendientes SSI, la semántica completa de los filtros y la calificación competitiva en hardware Linux dedicado. [Ejecución HTTP](HTTP-EXECUTION-ENGINE.md) [Evidencia del hito](../compatibility/evidence/milestone-14/README.md)

1. **Entregado en este árbol:** HTTP/1.1, pool propio, Docker, logs, TCP/Unix, routing,
   balanceo, streaming/SSE, límites y recarga con pruebas. Esta fase incluye algunas piezas
   adelantadas de fase 2. Consulte VALIDATION para separar pruebas ejecutadas de scripts.
2. **TLS/WebSocket implementados:** rustls inbound/upstream, aislamiento por generación y SNI/CA, timeout TLS,
   WebSocket bidireccional, cierre y cuotas retenidas. Evidencia en INCREMENT2.
   **Pendiente:** mTLS, ACME, health checks HTTP/2/gRPC,
   jitter/circuit breaker, DNS con TTL autoritativo/drenaje y allowlists de proxies confiables.
   Ampliar el clock duro por stream de HTTP/2 a HTTP/1.1; añadir parser-level
   telemetry, offload adicional de recargas y fuzzing diferencial HTTP. Stress test de clientes
   lentos, uploads half-close y churn de configuración. Aún no afirmar versión productiva completa.
3. **Colector local implementado:** proceso opcional, tail JSONL, checkpoints y spool
   transaccional acotado, rotación por rename, exportación offline y transporte experimental
   HTTPS con reintentos. Pruebas y garantías en COLLECTOR y VALIDATION-3.
   **Integración local independiente completada:** ocho casos con adaptador real,
   autenticación y sink sobre Moto. **Pendiente:** despliegue cloud, login y demo
   completa de dashboard; no se afirma AWS real. Ver COMBINED-VALIDATION.
4. **HTTP/2 y gRPC implementados:** ALPN/prior knowledge, multiplexación real, cuotas
   de streams, GOAWAY/drenaje, trailers y las cuatro modalidades gRPC. Límites y pruebas
   reproducibles en HTTP2 y VALIDATION-4. **Pendiente:** FastCGI, uwsgi, TCP/UDP,
   estáticos/caché según prioridad. Cada protocolo requiere código, interoperabilidad y pruebas.
   Evaluación independiente de HTTP/3. Optimizar pools/sharding solo con perfiles y resultados.

5. **Timeout HEADERS HTTP/2 implementado:** reloj absoluto de entrada para frames
   parciales y bloques HEADERS/CONTINUATION, incluidos trailers, después de TLS
   o en claro. Cierre y cancelación por conexión; pruebas Docker en VALIDATION-5.
6. **Fuzzing y estrés HTTP/2 implementados:** target libFuzzer sobre el observador
   de producción y pruebas Docker con cuotas pequeñas, saturación, cancelación,
   errores de framing y recuperación de recursos. Gauges de permisos y tareas;
   evidencia y comandos en VALIDATION-6.
   **Pendiente:** campañas más largas y distribuidas, comparación diferencial con
   otros stacks HTTP/2 y cargas de producción. No se afirma certificación RFC
   exhaustiva, ausencia universal de fugas ni resistencia DDoS.
7. **Benchmark HTTP/1.1 comparativo implementado:** runner Docker reproducible para Cauce
   y NGINX estable, un proxy por ejecución, mismos fixtures y cargas con logs apagados y
   encendidos. Ocho escenarios: normal, delayed, saturation, TLS warm, TLS cold, SSE,
   slow-reader y WebSocket. Registra CPU del cgroup, memoria del cgroup, RSS, threads,
   file descriptors, conexiones y reutilización. La configuración de referencia limita
   ambos proxies a 1 CPU, 256 MiB y 32 solicitudes/conexiones upstream; conserva la
   diferencia entre cuota global de solicitudes activas de NGINX y límites del pool Cauce.
   Resultados, recursos, imágenes y límites de interpretación se documentan en
   [VALIDATION-7.md](VALIDATION-7.md). El benchmark no demuestra superioridad general.

8. **Benchmark HTTP/2 y gRPC implementado:** NGINX con `proxy_http_version 2` y `grpc_pass`, nueve escenarios, tres repeticiones, límites de entrada 16 streams por sesión y 32 requests globales; raw offers, RPCs, recursos, contadores backend y gates de recuperación. TLS valida CA/nombre en ambos tramos. El runtime 0.7.0 permanece igual. Ver [VALIDATION-8.md](VALIDATION-8.md) y [demo offline](DEMO.md). Esa entrega no verificó el adaptador local posterior de Connectivity; el estado actualizado se documenta en [CONNECTIVITY.md](CONNECTIVITY.md).

9. **Pruebas de fallos y recuperación implementadas:** backend detenido y POST cortado sin reintento, recarga válida/inválida durante carga, liberación de permisos/FDs, disco lleno real y fallo de rotación del logger, spool saturado, SQLite sin espacio y reinicio del colector tras SIGKILL. Cauce **0.9.0** repara el tail JSONL incompleto y entrega su inode a rotación antes de escribir otra vez; prueba integrada del checkpoint. Resultados y límites en [VALIDATION-9.md](VALIDATION-9.md), comando reproducible en [tests/resilience](../tests/resilience/README.md).

Pendiente: benchmarks de rendimiento bajo fallos, rampas de capacidad, campañas
prolongadas y fallos de almacenamiento más amplios (I/O bloqueada, corrupción,
pérdida eléctrica y reinicio de VM). Los tmpfs de prueba se mantienen montados
al reiniciar procesos. Las mediciones locales no equivalen a producción ni
establecen superioridad fuera de sus cargas y límites.

**Parche 0.9.1 de contrato:** ACK HTTP 200 exacto y errores sin contenido del receptor; ejemplo de configuración offline con límites del adaptador local. Ver [CONNECTIVITY.md](CONNECTIVITY.md) y la [auditoría del pedido original](REQUIREMENTS-AUDIT.md). Las pruebas cliente con fixtures no sustituyen los gates de despliegue/servidor.

10. **Promoción local validada:** health checks HTTP/1 opt-in y protección del frontier observado del colector; 39 tests Rust y ocho casos locales de integración. Ver COMBINED-VALIDATION.

## Programa de paridad NGINX OSS

| Milestone | Gate |
| --- | --- |
| Reference inventory and baseline | Generate the pinned module/directive registry, execute the existing test suites, and retain raw historical reproductions plus native results for both Linux architectures. |
| Routing and request-path cost | Compare the compiled matcher, event construction, config snapshots and maintenance scheduling independently. Preserve reload, path behavior, protocol limits and backpressure. |
| Versioned configuration | Validate YAML and TOML through the same configuration model. Publish editor schema and run SIGHUP rejection and rollback checks. Inventory unsupported NGINX migration semantics before emitting an equivalent config. |
| Endpoint pooling and balancing | Attribute contention with Linux runtime data, then compare sharding and group state while tracking global and endpoint capacity. |
| Protocols and modules | Validate TLS and listener extensions, stream and mail proxying, file serving and caching, gateways, policies, filters, and programmable extensions against pinned reference fixtures. |
| Release evidence | Reproduce SLO goodput, resources, recovery and stability with pinned NGINX, HAProxy and Pingora on the same native hosts. |

Milestone 2B established the diagnostics and benchmarks that Milestone 2C continues. Its retained
changes fix independently reproduced lease races and eliminate allocations
from pool bookkeeping and access log serialization. The original two-worker
transport error still requires attribution. Linux ARM64 and AMD64 capacity,
hardware profiles and competitive parity remain open. Use the isolated pool
layout study and the native runner to qualify the next dataplane experiment
before selecting a new pool, timer design or runtime setting.
[Milestone 2B results and open gates](PERFORMANCE-MILESTONE-2B.md).

Statuses and evidence live in [the compatibility registry](../compatibility/nginx-oss.yaml) and [program status](../STATUS.md).


Milestone 2C was the gate before functional expansion. The compact
pool remains the default with endpoint sharding available for experiments.
Native hardware and qualified competitive results remain pending. Resume
with the ARM64 and AMD64 campaigns, repeat the transport-tail diagnosis,
and use the native paired pool comparisons to decide whether to automate
strategy selection.
[Milestone 2C report](PERFORMANCE-MILESTONE-2C.md)
[Compatibility backlog ordered by migration impact](NGINX-COMPATIBILITY-BACKLOG.md).

## Milestone 3

The native qualification, functional parity and production readiness
tracks advance independently. The first functional slice implements
wildcard virtual hosts and literal exact locations, with NGINX socket
comparison and YAML reload/rollback validation. The migration preview
covers the corresponding literal subset and reports confidence. Continue
from the migration and protocol gaps in the source-derived registry.
[Functional parity report](FUNCTIONAL-PARITY.md)
[Native qualification](PERFORMANCE-NATIVE.md).

The AMD64 benchmark establishes one matched HTTP/1.1 comparison and
several confirmed capacity points. Resume ARM64 after independent
AWS cleanup verification. Requalify generator and backend headroom
before multicore scaling, sustain a clean stability run, and compare
the corrected compact and sharded implementations with seven
paired repetitions. The production-readiness queue includes richer
migration diagnostics, supply-chain inventory and protocol-boundary
validation. [Production status](../STATUS.md).

## Milestone 4

The gateway supports flat location precedence and static route-level
request and response header policies. The compatibility queue continues
with rewrites, redirects, trusted forwarding, weighted balancing and
traffic limits. Certificate selection and mutual TLS precede the next
web serving and caching slice. [Functional coverage](FUNCTIONAL-PARITY.md).

The revised auditor distinguishes warm-up and generator queue loss from
an attributable saturation boundary. The ARM64 artifacts are staged.
Control-plane reconciliation remains the prerequisite for any new
AWS run. [Performance and lifecycle](PERFORMANCE-MILESTONE-4.md).

## Milestone 5

The checkpoint covers trusted IPv4/IPv6 forwarding, bounded internal and
external route actions, weighted and hash balancing, and shared bounded
admission. Nested NGINX locations, full PCRE and variable semantics,
directive inheritance, exact hash compatibility and combined admission
zones remain open. [Gateway coverage](FUNCTIONAL-PARITY.md#milestone-5-production-gateway).

The checkpoint also adds active HTTP/2 and gRPC health probes, exact SNI
selection and downstream and upstream mutual TLS. The next increments
cover DNS TTL and connection retirement, upstream backoff, circuit
breaking and certificate automation. Retries require separate
request-transmission and replay-safety gates.
Native capacity and feature-overhead qualification resumes after AWS
identity, previous resources and charges are verified.
[Performance and lifecycle](PERFORMANCE-MILESTONE-5.md).

## Milestone 6

Static delivery, direct responses, bounded memory caching and streaming
gzip and Brotli use the compiled route pipeline. The remaining extensions
include disk durability and quotas, background cache revalidation,
authoritative DNS, upstream resilience and ACME.
[Content validation and limits](PERFORMANCE-MILESTONE-6.md).

## Milestone 7

Layer 4 is checkpointed independently of HTTP/3. TCP supports direct
IP and Unix upstreams with half-close and configurable socket options.
UDP uses bounded associations and response credit. TLS preread and
trusted PROXY share the TCP listener. The HTTP/3 increment adds a
QUIC listener and reuses the HTTP policies. Separate HTTP and HTTPS
sockets can coexist with the original listener syntax.
[Milestone report](PERFORMANCE-MILESTONE-7.md).

The next increments cover shared authoritative DNS and address retirement,
protocol-specific upstream resilience, background stale revalidation,
disk cache recovery and quotas, and ACME staging and renewal. Native
Linux benchmarks must establish per-workload capacity, packet cost,
and disabled-module overhead before promotion.

## Milestone 8 y puertas de Cauce 1.0

El checkpoint funcional incluye FastCGI, uWSGI, SCGI e interceptación de
autenticación para SMTP, IMAP y POP3 con TLS y backends declarados.
Las pruebas diferenciales cubren subconjuntos de NGINX 1.30.8.
[Estado](../STATUS.md#milestone-8-functional-checkpoint)
[Interoperabilidad y mediciones](PERFORMANCE-MILESTONE-8.md).

Cauce 1.0 requiere los siguientes incrementos independientes.

1. Resolver asíncrono compartido. Respetar TTL y caché negativa, publicar
   cambios de dirección y retirar conexiones anteriores sin interrumpir
   sesiones establecidas. Añadir presupuestos de retry y recuperación por
   protocolo mediante fallos deterministas.
2. Revalidación HTTP en segundo plano con publicación cercada por
   generación e invalidación. Implementar almacenamiento en disco con
   publicación atómica, cuotas y recuperación de caída y ENOSPC.
3. ACME contra Pebble y staging. Añadir renovación, publicación atómica y
   un contrato para DNS-01. Stream TLS requiere terminación y verificación
   upstream independientes de TLS passthrough.
4. Recarga de sockets Stream y mail con ownership atómico, rollback y
   drenaje demostrado. La recarga de rutas y certificados web ya
   conserva las garantías existentes.
5. Perfiles opcionales de compilación, límites de tamaño y medidas de
   memoria/allocaciones. La distribución completa sigue siendo el valor
   predeterminado. La calificación nativa exige artefactos checksummed,
   controles directos, objetivos de carga y autorización de presupuesto.

## Milestone 9 checkpoint

Shared DNS and address retirement, HTTP and application resilience,
background revalidation, a disk cache tier, local ACME, Stream TLS,
bounded include migration and optional distribution profiles have
implementation and test coverage in this tree. Retained Stream/mail
listener policy changes, broader NGINX semantics, programmable extensions,
and native release qualification remain open.

[Open gates](CAUCE-1.0-GAP-ANALYSIS.md)
[Milestone 9 evidence](PERFORMANCE-MILESTONE-9.md).

## Milestone 10 compatibility checkpoint

The pinned differential framework verifies nested routing, literal header
filtering and upstream SNI. The compatibility queue prioritizes HTTP
inheritance beyond literal policies, PCRE, variables and maps, followed by
proxy buffering and filters. Stream and mail retained-socket lifecycle,
DNS-01 and add-on semantics remain separate workstreams. The bundled SQLite
advisory is resolved. Release qualification follows mandatory compatibility
and native performance gates.
[Compatibility evidence](PERFORMANCE-MILESTONE-10.md)
[Source-derived queue](COMPATIBILITY-TOOLING.md).

## Milestone 11 semantic foundations

Registration manifests now gate equivalent classifications. The
first proof covers `internal`. Shared work continues on context
merges, expressions, bounded PCRE2, and ordered execution phases.
Eligibility for release continues to depend on all mandatory
compatibility, operational, and native performance gates.
[Semantic dependency graph](../compatibility/semantic-dependency-graph.json)
[Milestone report](PERFORMANCE-MILESTONE-11.md).

## Milestone 12 checkpoint

The semantic compiler, request expressions, maps, bounded PCRE2 and ordered access are implemented. Next compatibility work starts with terminal internal transitions and upstream response-phase policy. Native campaign readiness and full directive qualification remain release gates. [Implemented scope and evidence](MILESTONE-12-SEMANTIC-COMPILER.md).

## Milestone 13

El motor upstream comparte presupuestos compilados, almacenamiento acotado y reintento anterior a la transmisión. Las comparaciones FastCGI, SCGI y uWSGI cubren una parte de la familia de timeouts. Quedan pendientes la equivalencia de temporizadores HTTP, las transiciones terminales, las políticas completas de reintento y la calificación nativa de rendimiento. [Motor upstream](UPSTREAM-POLICY-ENGINE.md) [Rendimiento](PERFORMANCE-MILESTONE-13.md)
