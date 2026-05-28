# Documentacion tecnica del codigo

Este documento describe la estructura interna del proyecto CHPSR y explica con mayor detalle el funcionamiento del cifrado simetrico basado en una matriz mutable inspirada en movimientos de cubo de Rubik. La intencion es que sirva como guia tecnica para entender como se organiza el codigo, como fluye un mensaje cifrado de extremo a extremo y que responsabilidades tiene cada modulo.

> Nota criptografica: CHPSR es un algoritmo experimental y educativo. Aunque el proyecto incorpora RSA-OAEP, HMAC-SHA256 e integridad de payload, el cifrado simetrico propio no debe asumirse como sustituto de cifradores auditados como AES-GCM o ChaCha20-Poly1305 para usos reales de alta seguridad.

## Vision general

El proyecto implementa un sistema de mensajeria cifrada para Telegram. Cada usuario genera un par de claves RSA; cuando alguien envia un secreto, el contenido se cifra con una semilla simetrica temporal y esa semilla se protege con la clave publica RSA del destinatario.

El flujo general es:

1. El usuario emisor escribe un mensaje en texto plano.
2. El sistema genera una semilla aleatoria de 32 bytes.
3. El texto se convierte a bytes UTF-8.
4. Los bytes se cifran con `CHPSRCipher`, usando una matriz mutable de 16x16.
5. La semilla se cifra con RSA-OAEP usando la clave publica del destinatario.
6. Se genera un payload transportable con version, metadatos, estado inicial de la matriz e integridad HMAC.
7. El destinatario recibe el payload, descifra la semilla con su clave privada y reconstruye el mismo flujo simetrico.
8. El mensaje se descifra aplicando la transformacion inversa sobre la misma secuencia de matrices.

## Estructura de modulos

### `chpsr/rubik.py`

Contiene el modelo de matriz mutable y la generacion deterministica de movimientos. Es el nucleo del cifrado simetrico:

- `RubikMatrix`: representa una matriz de 16x16 con los 256 valores posibles de un byte.
- `RubikMove`: describe un movimiento sobre filas, columnas o bloques.
- `MoveStream`: produce una secuencia deterministica de movimientos y desplazamientos a partir de una semilla.
- `audit_seed_cycles`: valida que una semilla no produzca ciclos demasiado cortos al mutar la matriz.

### `chpsr/chpsr.py`

Implementa el cifrado y descifrado de datos:

- `CHPSRCipher`: cifra y descifra bytes/texto usando la matriz Rubik.
- `HybridPayload`: representa la parte criptografica del mensaje cifrado.
- `encrypt_hybrid`: combina cifrado simetrico CHPSR, cifrado RSA de la semilla e integridad.
- `decrypt_hybrid`: valida integridad, recupera la semilla y descifra el texto.
- `SpatialIntegrityError`: error especifico para payloads alterados o inconsistentes.

### `chpsr/asymmetric.py`

Agrupa operaciones RSA:

- Generacion de pares de claves RSA de 2048 bits.
- Cifrado de la semilla simetrica con clave publica.
- Descifrado de la semilla con clave privada.

### `chpsr/payload.py`

Define el formato de transporte del mensaje:

- Version del protocolo.
- Algoritmo usado.
- Semilla cifrada.
- Texto cifrado.
- Huella del estado inicial de la matriz.
- Etiqueta HMAC de integridad.
- Identificadores opcionales de emisor y destinatario.

El payload final se empaqueta con el prefijo `CHPSR1:` para que el bot pueda reconocerlo dentro de un mensaje de Telegram.

### `chpsr/identity_store.py`

Gestiona el registro local de identidades de Telegram:

- ID de Telegram.
- Username.
- Nombre visible.
- Clave publica.
- Ruta de clave privada local.

La persistencia se realiza con SQLite.

### `chpsr/messaging.py`

Orquesta el envio y revelado de secretos desde la perspectiva de usuarios:

- Resuelve destinatarios por ID o username.
- Valida que existan claves.
- Crea mensajes cifrados listos para enviar.
- Valida que el destinatario correcto sea quien intenta descifrar.

### `chpsr/bot.py`

Expone la funcionalidad mediante comandos de Telegram. Entre otras cosas, permite:

- Generar claves.
- Consultar la clave publica.
- Listar usuarios registrados.
- Enviar secretos.
- Revelar secretos pegando el payload o respondiendo al mensaje cifrado.

## Modelo de cifrado simetrico

El componente mas importante del cifrado simetrico es la matriz de 16x16. Como una matriz de ese tamano contiene exactamente 256 posiciones, puede almacenar una permutacion completa de todos los valores posibles de un byte:

```text
16 x 16 = 256 valores
Rango de byte = 0..255
```

La matriz no contiene texto, caracteres ni bits individuales. Contiene valores numericos de byte. Cada posicion guarda un valor entre `0` y `255`, sin repetirse.

En `chpsr/rubik.py` se definen estas constantes:

```python
SIZE = 16
ALPHABET_SIZE = SIZE * SIZE
```

Esto permite que cada byte de entrada pueda localizarse dentro de la matriz y luego transformarse mediante desplazamientos espaciales.

## Inicializacion de la matriz

La matriz inicial se deriva de una semilla secreta. Esta semilla se genera aleatoriamente para cada mensaje y debe ser conocida por emisor y destinatario. Para que ambos obtengan la misma matriz, el estado inicial se calcula de manera deterministica.

La funcion interna `_initial_matrix` construye primero la lista ordenada de bytes:

```python
values = list(range(ALPHABET_SIZE))
```

Luego calcula un entero a partir de SHA-256:

```python
seed_int = int.from_bytes(
    hashlib.sha256(seed + b":initial-state").digest(),
    "big",
)
```

Ese entero alimenta un generador pseudoaleatorio local:

```python
rng = random.Random(seed_int)
rng.shuffle(values)
```

El resultado es una permutacion deterministica de los 256 valores. Si la semilla es la misma, la matriz inicial sera identica. Si la semilla cambia, la matriz inicial tambien cambia.

Finalmente, la lista se divide en 16 filas:

```python
return [values[i : i + SIZE] for i in range(0, ALPHABET_SIZE, SIZE)]
```

## Indice de posiciones

Para cifrar un byte se necesita saber en que coordenada de la matriz se encuentra. Buscarlo recorriendo las 256 posiciones en cada paso seria innecesario, por eso `RubikMatrix` mantiene un indice auxiliar:

```python
positions[value] = (row_index, col_index)
```

Este indice permite resolver rapidamente:

```python
row, col = matrix.position_of(plain_byte)
```

Cada vez que la matriz muta, las posiciones cambian. Por eso, despues de cada movimiento se reconstruye el indice con `_index_positions()`.

## Generacion de movimientos

El cifrado no usa una matriz fija. Despues de procesar cada byte, la matriz se modifica. La secuencia de mutaciones es generada por `MoveStream`.

Para cada posicion `index` del mensaje, se calcula un bloque de bytes con SHAKE-256:

```python
digest = hashlib.shake_256(
    self.seed + b":chpsr-frame:" + index.to_bytes(8, "big")
).digest(8)
```

Ese digest define cuatro datos:

- Tipo de movimiento: uno de `R`, `L`, `U`, `D`, `F`, `B`.
- Capa o fila/columna/bloque afectado.
- Cantidad de posiciones a rotar.
- Desplazamiento espacial de fila.
- Desplazamiento espacial de columna.

Conceptualmente, cada byte del mensaje tiene su propio frame criptografico:

```text
frame(index) = movimiento + desplazamiento_fila + desplazamiento_columna
```

Como el frame depende de la semilla y del indice, el emisor y el receptor pueden reconstruir exactamente la misma secuencia sin tener que enviarla dentro del payload.

## Transformacion de un byte

La transformacion simetrica combina sustitucion y movimiento espacial sobre una matriz que cambia en cada paso.

Para cifrar un byte:

1. Se obtiene el frame correspondiente al indice actual.
2. Se busca la posicion del byte plano dentro de la matriz.
3. Se aplican desplazamientos de fila y columna.
4. Se lee el valor ubicado en la nueva posicion.
5. Ese valor se emite como byte cifrado.
6. Se aplica el movimiento del frame para mutar la matriz.

En `CHPSRCipher.encrypt_bytes`:

```python
row, col = matrix.position_of(plain_byte)
cipher_byte = matrix.value_at(row + row_offset, col + col_offset)
encrypted.append(cipher_byte)
matrix.apply(move)
```

Si se expresa como formula:

```text
posicion(byte_plano) = (r, c)
byte_cifrado = matriz[(r + dr) mod 16][(c + dc) mod 16]
```

Donde:

- `r` y `c` son las coordenadas actuales del byte plano.
- `dr` es el desplazamiento de fila.
- `dc` es el desplazamiento de columna.
- La operacion modulo 16 mantiene la coordenada dentro de la matriz.

El descifrado invierte el desplazamiento, pero aplica la misma mutacion despues de procesar cada byte:

```python
row, col = matrix.position_of(cipher_byte)
plain_byte = matrix.value_at(
    (row - row_offset) % SIZE,
    (col - col_offset) % SIZE,
)
decrypted.append(plain_byte)
matrix.apply(move)
```

La razon por la que el receptor aplica el mismo movimiento, y no el movimiento inverso, es que ambos deben avanzar por la misma secuencia de estados. En el byte `n`, ambos necesitan la matriz en el mismo estado `n`; despues de procesarlo, ambos pasan al estado `n + 1`.

## Mutaciones de la matriz

Los movimientos se inspiran en operaciones de un cubo de Rubik, pero adaptadas a una matriz plana de 16x16.

La clase `RubikMove` representa una mutacion:

```python
@dataclass(frozen=True)
class RubikMove:
    name: Literal["R", "L", "U", "D", "F", "B"]
    layer: int
    amount: int = 1
    inverse: bool = False
```

Los movimientos se interpretan asi:

| Movimiento | Efecto |
| --- | --- |
| `R` | Rota una columna hacia abajo. |
| `L` | Rota una columna reflejada hacia arriba. |
| `U` | Rota una fila hacia la izquierda. |
| `D` | Rota una fila reflejada hacia la derecha. |
| `F` | Rota un bloque de 8x8 en sentido horario. |
| `B` | Rota un bloque reflejado de 8x8 en sentido contrario. |

La aplicacion del movimiento ocurre en `RubikMatrix.apply`:

```python
if move.name == "R":
    self._rotate_column(move.layer, amount)
elif move.name == "L":
    self._rotate_column(SIZE - 1 - move.layer, -amount)
elif move.name == "U":
    self._rotate_row(move.layer, -amount)
elif move.name == "D":
    self._rotate_row(SIZE - 1 - move.layer, amount)
elif move.name == "F":
    self._rotate_block(move.layer % 4, amount)
elif move.name == "B":
    self._rotate_block(3 - (move.layer % 4), -amount)
```

### Rotacion de filas

Una rotacion de fila desplaza todos los valores de una fila de forma circular. Ningun valor se pierde: los elementos que salen por un extremo reaparecen por el otro.

```text
Antes:    [10, 20, 30, 40]
Rotar +1: [40, 10, 20, 30]
```

En el codigo:

```python
shift = amount % SIZE
self.matrix[row_index] = row[-shift:] + row[:-shift]
```

### Rotacion de columnas

La rotacion de columna es equivalente, pero aplicada verticalmente. Se extrae la columna, se rota y se escribe de nuevo en la matriz:

```python
column = [self.matrix[row][col_index] for row in range(SIZE)]
rotated = column[-shift:] + column[:-shift]
for row in range(SIZE):
    self.matrix[row][col_index] = rotated[row]
```

### Rotacion de bloques

La matriz 16x16 se divide en cuatro bloques de 8x8:

```text
+---------+---------+
| bloque0 | bloque1 |
+---------+---------+
| bloque2 | bloque3 |
+---------+---------+
```

Los movimientos `F` y `B` rotan uno de esos bloques. Una rotacion de bloque cambia simultaneamente filas y columnas internas del cuadrante seleccionado.

En el codigo, la rotacion se implementa con transposicion e inversion de filas:

```python
rotated = [list(row) for row in zip(*block[::-1])]
```

Esto equivale a una rotacion de 90 grados en sentido horario. Para aplicar varias rotaciones, el proceso se repite `amount % 4` veces.

## Invariantes importantes

El diseno de la matriz depende de que ciertas propiedades se mantengan siempre:

1. La matriz siempre contiene 256 valores.
2. Cada valor de byte aparece exactamente una vez.
3. Las mutaciones solo reordenan valores; no crean ni eliminan bytes.
4. Emisor y receptor deben usar la misma semilla.
5. Emisor y receptor deben aplicar la misma secuencia de mutaciones.

Estas propiedades permiten que cada byte cifrado pueda mapearse de vuelta a su byte original.

La funcion `fingerprint` ayuda a representar un estado de matriz como hash:

```python
flat = bytes(value for row in self.matrix for value in row)
return hashlib.sha256(flat).hexdigest()
```

Actualmente se usa para guardar la huella del estado inicial, no para enviar la matriz completa.

## Sincronizacion espacial

El cifrado es sensible al orden y a la integridad del payload. Si se altera un byte del criptograma, se cambia la semilla cifrada o se modifica la huella del estado inicial, el descifrado puede perder sincronizacion.

Por eso el proyecto define el error:

```python
SPATIAL_SYNC_ERROR = (
    "Error: El criptograma ha perdido sincronizacion espacial o fue modificado"
)
```

Y lo encapsula en `SpatialIntegrityError`.

La sincronizacion espacial significa que el receptor debe reconstruir exactamente:

- La misma matriz inicial.
- El mismo frame para cada indice.
- La misma mutacion despues de cada byte.
- El mismo orden de bytes cifrados.

Si cualquiera de estos elementos cambia, el proceso deja de ser reversible de forma confiable.

## Integridad del mensaje

El proyecto agrega una capa de integridad con HMAC-SHA256. La etiqueta se calcula usando una clave derivada de la semilla:

```python
key = hashlib.sha256(seed + b":chpsr-auth").digest()
```

Luego se firma un mensaje compuesto por:

- Semilla cifrada en Base64.
- Texto cifrado en Base64.
- Huella SHA-256 del estado inicial de la matriz.

La verificacion se realiza con comparacion constante:

```python
hmac.compare_digest(received_tag, expected_tag)
```

Esto evita aceptar payloads modificados. Tambien permite detectar errores antes de entregar texto descifrado al usuario.

## Cifrado hibrido

El cifrado hibrido combina dos enfoques:

- RSA-OAEP protege la semilla simetrica.
- CHPSR cifra el contenido del mensaje.

La funcion `encrypt_hybrid` genera una semilla nueva, cifra el mensaje y empaqueta los elementos criptograficos:

```python
seed = _generate_audited_seed()
ciphertext = CHPSRCipher(seed).encrypt_text(plaintext)
encrypted_seed = rsa_encrypt_seed(seed, recipient_public_key_pem)
```

El destinatario ejecuta el proceso contrario en `decrypt_hybrid`:

```python
seed = rsa_decrypt_seed(encrypted_seed, private_key_pem)
plaintext = CHPSRCipher(seed).decrypt_text(ciphertext)
```

La ventaja de este diseno es que el mensaje puede tener cualquier longitud razonable, mientras que RSA solo se usa para proteger una semilla pequena.

## Formato de payload

El payload transportable se define en `TransportPayload`. Su salida contiene informacion como:

```json
{
  "version": "CHPSR1",
  "algorithm": "RSA-OAEP+CHPSR-RUBIK-16x16",
  "encrypted_seed_b64": "...",
  "ciphertext_b64": "...",
  "rubik_state": {
    "matrix_size": 16,
    "alphabet_size": 256,
    "derivation": "sha256(seed || ':initial-state')",
    "initial_state_sha256": "..."
  },
  "integrity": {
    "algorithm": "HMAC-SHA256",
    "auth_tag_b64": "...",
    "scope": "encrypted_seed_b64|ciphertext_b64|rubik_state.initial_state_sha256"
  }
}
```

Para enviarlo por Telegram, el JSON se codifica en Base64 URL-safe y se antepone el prefijo:

```text
CHPSR1:<payload-base64url>
```

Este prefijo permite que el bot detecte facilmente que un mensaje contiene un criptograma compatible.

## Flujo de envio en el bot

Cuando un usuario ejecuta el comando de envio, el modulo `messaging.py` realiza las validaciones principales:

1. Verifica que el emisor este registrado.
2. Resuelve el destinatario por username o ID.
3. Verifica que el destinatario tenga clave publica.
4. Cifra el mensaje con `encrypt_hybrid`.
5. Empaqueta el resultado como `TransportPayload`.
6. Devuelve el texto transportable para que el bot lo envie al destinatario.

El bot no necesita conocer los detalles del algoritmo simetrico. Su responsabilidad es recibir comandos, identificar usuarios, llamar a la capa de mensajeria y entregar resultados.

## Flujo de descifrado en el bot

Para revelar un secreto, el bot puede tomar el payload desde el argumento del comando o desde el mensaje respondido por el usuario. Luego:

1. Extrae el texto `CHPSR1:...`.
2. Verifica que exista una identidad local del usuario.
3. Carga la clave privada asociada.
4. Desempaqueta el payload.
5. Comprueba que el destinatario coincida, si el payload incluye `recipient_id`.
6. Descifra la semilla RSA.
7. Verifica integridad HMAC y estado inicial.
8. Ejecuta `CHPSRCipher.decrypt_text`.

Esta separacion es importante: el bot maneja interaccion, `messaging.py` maneja reglas de negocio y `chpsr.py` maneja criptografia.

## Pruebas automatizadas relevantes

Las pruebas estan organizadas en la carpeta `tests`. Las mas relacionadas con esta documentacion son:

- `tests/test_crypto_engine.py`: valida cifrado y descifrado del motor simetrico/hibrido.
- `tests/test_integrity_and_cycles.py`: valida deteccion de alteraciones e inspeccion de ciclos de matriz.
- `tests/test_payload_and_identity.py`: valida empaquetado de payload e identidades.
- `tests/test_secure_messaging.py`: valida creacion y revelado de mensajes entre usuarios.
- `tests/test_bot_commands.py`: valida comportamiento esperado de comandos del bot.

Estas pruebas ayudan a confirmar que los cambios de estructura, payload e integridad no rompan el flujo principal.

## Consideraciones y limitaciones

El sistema tiene fortalezas pedagogicas claras:

- Muestra un flujo de cifrado hibrido completo.
- Separa claves asimetricas, cifrado simetrico, payload y bot.
- Usa integridad autenticada para detectar manipulaciones.
- Permite explicar visualmente la relacion entre texto plano, bytes, matriz, mutaciones y payload.

Tambien tiene limites importantes:

- El cifrado CHPSR no es un estandar criptografico auditado.
- La seguridad real no debe basarse solo en complejidad visual o mutaciones espaciales.
- El uso de `random.Random` es deterministico y adecuado para reproducir la matriz desde una semilla, pero no debe confundirse con un generador criptografico para producir secretos. La semilla si se genera con `secrets.token_bytes`.
- La perdida, exposicion o mala gestion de claves privadas compromete la confidencialidad.
- Telegram transporta el payload, pero no participa en el cifrado ni puede recuperar mensajes si el usuario pierde su clave privada.

## Resumen tecnico

CHPSR cifra texto convirtiendolo primero a bytes y aplicando una transformacion reversible sobre una matriz de 16x16 derivada de una semilla secreta. Para cada byte, se localiza su posicion en la matriz, se desplaza la coordenada segun un frame deterministico y se obtiene el byte cifrado desde esa nueva posicion. Luego la matriz muta mediante rotaciones de filas, columnas o bloques.

El receptor, al recuperar la misma semilla con su clave privada RSA, reconstruye la misma matriz inicial y la misma secuencia de frames. Para descifrar, invierte el desplazamiento de cada byte, pero mantiene la misma secuencia de mutaciones. La integridad HMAC y la huella del estado inicial ayudan a detectar alteraciones del payload antes de aceptar el resultado.
