# Contrato de aceptación del servicio de referencia

Solo HTTP/1.1 de loopback, un POST de longitud declarada, digest SHA-256
y una clave sintética por operación. Recibir un prefijo significa que el
handler pudo leerlo; guardarlo significa que los bytes están en un temporal
privado. Ninguno de esos pasos publica un objeto. Solo una transacción
SQLite confirmada publica conjuntamente el BLOB y la fila de operación.
Se devuelve el acuse después del commit. El GET por clave devuelve la
identidad confirmada; el GET por destino devuelve los bytes publicados.

Misma clave, destino y digest devuelven la operación previa. Un destino o
contenido distinto con la misma clave debe producir 409 y conservar el
original. Un cuerpo incompleto o un digest incorrecto debe dejar cero
objetos y operaciones nuevos. El arranque del único proceso propietario
descarta sus temporales huérfanos antes de atender. Se exige recuperación
en cinco segundos en este fixture. El corte después del commit y la pausa
de lectura son inyecciones privadas del laboratorio. No hay clientes de
salida, webhooks, credenciales ni datos de terceros.
