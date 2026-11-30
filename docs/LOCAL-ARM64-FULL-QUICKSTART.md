# Inicio rápido local · Local quickstart

[Español](#español) · [English](#english)

## Español

Usa este laboratorio desde la raíz del checkout si ya tienes Docker
activo, Bash, Git, `shasum`, el paquete Linux ARM64 Full de
`7a095a4f548d91c8875b58e2730b277c3038103b` y la imagen de laboratorio
`sha256:9ad0c47880881464036f8b5779f49a15d058154581404d0d50a20f9d11f3436e`
cargada localmente. Usa la ruta del paquete preparado cuyo archivo
`SOURCE` y hashes correspondan al [recibo de distribución][distribution].

```sh
package=work/arm64-full-e2e/distribution.V4cD7C/full/linux_arm64
bash compatibility/evidence/linux-arm64-full-e2e/distribution/smoke.sh "$package"
```

El runner verifica el manifiesto y monta el paquete en solo lectura
en un contenedor sin red externa ni puertos publicados. Valida YAML v1
con `cauce check` y arranca el proxy con los mismos bytes. Una petición
al origen sintético de loopback produce un único evento de acceso.
El collector lee ese log dos veces en modo `spool`, guardando el
mismo lote en SQLite. Busca estos campos en la salida:

| Campo | Valor esperado |
| --- | --- |
| `proxy.check` | `true` |
| `proxy.status` y `proxy.body` | `200` y `"origin-A\n"` |
| `proxy.request_id_matches_access_log` | `true` |
| `collector.events_after_each` y `collector.batches_after_each` | `[1, 1]` en ambos |
| `collector.integrity_check` y `collector.checkpoint_at_log_end` | `"ok"` y `true` |

El runner cierra el proxy y el origen, espera al collector y Docker
elimina solo el contenedor de esa corrida. Conserva el YAML, el log,
`state.db` y `result.json` en el directorio `spool.*` anunciado como
`Local smoke output`. Ese directorio es el único estado de la prueba.
La corrida usa artefactos locales, sin staging ni entrega a Connectivity.
[Recibo del smoke][smoke].

## English

Run this lab from the checkout root with Docker running, Bash, Git,
`shasum`, the staged Linux ARM64 Full package from
`7a095a4f548d91c8875b58e2730b277c3038103b`, and the locally loaded lab
image `sha256:9ad0c47880881464036f8b5779f49a15d058154581404d0d50a20f9d11f3436e`.
Use the staged package path whose `SOURCE` file and hashes match
the [distribution receipt][distribution].

```sh
package=work/arm64-full-e2e/distribution.V4cD7C/full/linux_arm64
bash compatibility/evidence/linux-arm64-full-e2e/distribution/smoke.sh "$package"
```

The runner verifies the manifest and mounts the package read-only
in a container with no external network or published ports.
It validates YAML v1 with `cauce check` and starts the proxy using
the same bytes. One request to the synthetic loopback origin produces
one access event. The collector reads the log twice in `spool` mode
and keeps the same batch in SQLite. Expect these fields in the output.

| Field | Expected value |
| --- | --- |
| `proxy.check` | `true` |
| `proxy.status` and `proxy.body` | `200` and `"origin-A\n"` |
| `proxy.request_id_matches_access_log` | `true` |
| `collector.events_after_each` and `collector.batches_after_each` | `[1, 1]` for each |
| `collector.integrity_check` and `collector.checkpoint_at_log_end` | `"ok"` and `true` |

The runner stops the proxy and origin and waits for the collector.
Docker removes only that run’s container. The YAML, log, `state.db`
and `result.json` remain in the `spool.*` directory printed as
`Local smoke output`. That directory holds all run state. This lab
uses local artifacts with no staging or delivery to Connectivity.
[Smoke receipt][smoke].

[distribution]: ../compatibility/evidence/linux-arm64-full-e2e/distribution/result.json
[smoke]: ../compatibility/evidence/linux-arm64-full-e2e/distribution/quickstart-result.json
