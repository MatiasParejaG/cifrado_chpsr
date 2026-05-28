# Detallamiento del proyecto CHPSR

## 1. Descripcion general

CHPSR es un proyecto de mensajeria cifrada aplicado sobre Telegram. Su objetivo es permitir que dos usuarios intercambien mensajes secretos usando un flujo criptografico propio, combinando cifrado asimetrico con un algoritmo simetrico experimental basado en una matriz mutable inspirada en movimientos de cubo de Rubik.

La idea central del proyecto es que el mensaje no viaje como texto legible, sino como un payload cifrado que solo el destinatario correcto puede revelar. Telegram funciona como canal de transporte, pero el contenido sensible se protege antes de enviarse.

En terminos simples:

```text
Texto plano -> bytes -> cifrado simetrico CHPSR -> payload -> Telegram
Telegram -> payload -> recuperacion de semilla -> descifrado CHPSR -> texto plano
```

El proyecto tiene un enfoque educativo y demostrativo. Busca mostrar como puede construirse un flujo completo de proteccion de mensajes: generacion de claves, cifrado del contenido, cifrado de la semilla, empaquetado del mensaje, envio, recepcion, validacion y descifrado.

## 2. Proposito del sistema

El sistema fue planteado para resolver una necesidad concreta: enviar mensajes privados entre usuarios de Telegram sin que el texto original quede expuesto directamente en la conversacion.

Los objetivos principales son:

- Permitir que cada usuario tenga su propia identidad criptografica.
- Cifrar mensajes de texto antes de enviarlos.
- Hacer que solo el destinatario pueda recuperar el contenido original.
- Representar el mensaje cifrado como un texto transportable por Telegram.
- Incluir verificaciones para detectar payloads alterados.
- Mantener una arquitectura modular que separe bot, gestion de usuarios, payload y cifrado.

## 3. Alcance funcional

Desde el punto de vista del usuario, el proyecto permite:

- Iniciar el bot y consultar comandos disponibles.
- Generar un par de claves RSA.
- Registrar automaticamente la identidad del usuario.
- Consultar la clave publica propia.
- Listar usuarios registrados.
- Enviar un secreto a otro usuario usando username o ID.
- Recibir un mensaje cifrado.
- Descifrar el mensaje usando el comando correspondiente.
- Descifrar tambien respondiendo directamente al mensaje cifrado.

El flujo esta pensado para que el usuario no tenga que manipular archivos criptograficos manualmente. El bot actua como interfaz principal.

## 4. Diseno general

El proyecto se organiza en capas. Cada capa tiene una responsabilidad clara:

| Capa | Responsabilidad |
| --- | --- |
| Bot de Telegram | Interaccion con usuarios y comandos. |
| Mensajeria | Validacion de emisor/destinatario y orquestacion del envio. |
| Identidades | Registro local de usuarios, claves publicas y claves privadas. |
| Payload | Formato transportable del mensaje cifrado. |
| Cifrado hibrido | Union entre RSA, CHPSR e integridad. |
| Matriz Rubik | Nucleo del cifrado simetrico experimental. |

Esta separacion permite que el bot no tenga que conocer los detalles internos de la matriz, y que el cifrado no dependa directamente de Telegram. Si en el futuro se quisiera transportar el payload por otro medio, la parte criptografica podria reutilizarse.

## 5. Arquitectura del proyecto

La arquitectura puede entenderse como un flujo de componentes:

```text
Usuario emisor
    |
    v
Bot de Telegram
    |
    v
Capa de mensajeria
    |
    +--> Registro de identidades
    |
    +--> Cifrado hibrido
              |
              +--> Cifrado simetrico CHPSR
              +--> RSA-OAEP para proteger la semilla
              +--> HMAC-SHA256 para integridad
    |
    v
Payload CHPSR1
    |
    v
Usuario destinatario
```

En recepcion, el flujo se recorre en sentido contrario:

```text
Payload recibido
    |
    v
Validacion de formato e identidad
    |
    v
Descifrado de semilla con clave privada
    |
    v
Verificacion de integridad
    |
    v
Descifrado simetrico CHPSR
    |
    v
Texto original
```

## 6. Funcionamiento general del envio

Cuando un usuario envia un secreto, ocurre lo siguiente:

1. El bot identifica al usuario emisor.
2. El sistema busca al destinatario por username o por ID.
3. Se verifica que el destinatario tenga una clave publica registrada.
4. Se genera una semilla secreta temporal para ese mensaje.
5. El mensaje se convierte a bytes.
6. Los bytes se cifran con el algoritmo simetrico CHPSR.
7. La semilla se cifra con RSA usando la clave publica del destinatario.
8. Se genera una etiqueta de integridad.
9. Todo se empaqueta en un payload transportable.
10. El bot envia el payload al destinatario.

La semilla es temporal: no se reutiliza como clave fija de usuario. Cada mensaje puede tener una semilla distinta, lo que evita que todos los mensajes dependan de un mismo estado simetrico permanente.

## 7. Funcionamiento general de la recepcion

Cuando el destinatario recibe un mensaje cifrado:

1. El bot detecta o recibe el payload `CHPSR1:...`.
2. Se valida que el usuario tenga una clave privada local asociada.
3. Se desempaqueta el payload.
4. Se verifica que el payload este dirigido al usuario correcto.
5. La semilla se descifra con la clave privada RSA del destinatario.
6. Se comprueba la integridad del mensaje.
7. Se reconstruye la matriz inicial usando la semilla.
8. Se ejecuta el descifrado simetrico.
9. El usuario recibe el texto original.

El punto importante es que el destinatario no necesita recibir la semilla en claro. La semilla viaja cifrada, y solo puede recuperarse con la clave privada correcta.

## 8. Logica del cifrado

El proyecto usa un esquema hibrido porque cada parte resuelve un problema diferente:

- El cifrado asimetrico RSA permite enviar de forma segura la semilla al destinatario.
- El cifrado simetrico CHPSR se encarga de transformar el contenido completo del mensaje.
- La integridad HMAC permite detectar modificaciones del payload.

Esta combinacion evita usar RSA directamente sobre todo el mensaje. RSA no esta pensado para cifrar textos largos de manera directa; es mas apropiado para proteger piezas pequenas de informacion, como una semilla o clave simetrica.

Por eso, el flujo elegido es:

```text
Mensaje completo -> cifrado con CHPSR
Semilla CHPSR -> cifrada con RSA
Payload final -> incluye ambos elementos protegidos
```

## 9. Cifrado simetrico basado en matriz

La parte mas distintiva del proyecto es el cifrado simetrico CHPSR. Su diseno parte de una observacion sencilla: un byte puede tener 256 valores posibles, desde `0` hasta `255`. Una matriz de 16x16 tambien tiene 256 posiciones.

Por eso, el algoritmo representa todos los valores posibles de un byte dentro de una matriz:

```text
16 x 16 = 256 posiciones
1 posicion = 1 valor posible de byte
```

La matriz actua como un tablero donde cada valor de byte ocupa una coordenada. Por ejemplo, un byte podria estar ubicado en la fila 3, columna 12. Otro byte podria estar en la fila 9, columna 1.

La clave conceptual es que la matriz no permanece fija. Despues de procesar cada byte, la matriz cambia. Esto hace que el mismo caracter no necesariamente produzca el mismo resultado en diferentes posiciones del mensaje.

## 10. De texto plano a bytes

Antes de cifrar, el texto se convierte a bytes usando UTF-8. Esto permite trabajar con cualquier caracter representable: letras, numeros, espacios, signos e incluso caracteres especiales.

Ejemplo:

```text
Texto: "HOLA"
Bytes: [72, 79, 76, 65]
```

El algoritmo no cifra directamente la letra `H`, sino el valor numerico `72`. Tampoco cifra directamente `O`, sino `79`.

Este paso es importante porque la matriz CHPSR trabaja con valores de byte, no con caracteres.

## 11. Matriz inicial

Para cifrar un mensaje se genera una semilla secreta. A partir de esa semilla se construye la matriz inicial.

La matriz contiene los valores `0..255`, pero mezclados en un orden que depende de la semilla. Si dos personas usan la misma semilla, obtienen la misma matriz inicial. Si la semilla cambia, la matriz resultante tambien cambia.

Ejemplo conceptual:

```text
Matriz ordenada:
0   1   2   3   ...
16  17  18  19  ...

Matriz derivada de semilla:
91  14  203  7   ...
88  41  12   250 ...
```

La matriz derivada no se envia completa en el payload. Solo se envia una huella del estado inicial para ayudar a verificar consistencia.

## 12. Transformacion de cada byte

Para cifrar un byte, el algoritmo sigue una logica espacial:

1. Busca donde esta el byte dentro de la matriz actual.
2. Calcula un desplazamiento de fila y columna.
3. Se mueve desde la posicion original hacia una nueva posicion.
4. Lee el valor ubicado en esa nueva posicion.
5. Ese valor se convierte en el byte cifrado.
6. Luego muta la matriz antes de procesar el siguiente byte.

Ejemplo a alto nivel:

```text
Byte plano: 72
Posicion actual de 72 en la matriz: fila 4, columna 10
Desplazamiento calculado: +3 filas, +2 columnas
Nueva posicion: fila 7, columna 12
Valor en esa posicion: 188
Byte cifrado: 188
```

El resultado no depende solo del valor `72`, sino tambien de:

- La matriz actual.
- La posicion del byte dentro de esa matriz.
- El desplazamiento calculado para ese indice del mensaje.
- Las mutaciones previas aplicadas a la matriz.

## 13. Por que la matriz muta

Si la matriz nunca cambiara, el cifrado seria mas predecible: el mismo byte tenderia a transformarse de la misma manera bajo condiciones similares. Para reducir esa repeticion, CHPSR cambia el tablero despues de cada byte.

La mutacion cumple una funcion parecida a cambiar las reglas espaciales a medida que se avanza por el mensaje. El primer byte se cifra con una matriz, el segundo con una version modificada, el tercero con otra version, y asi sucesivamente.

Ejemplo conceptual:

```text
Estado 0: matriz inicial
    -> cifra byte 0
    -> aplica movimiento

Estado 1: matriz modificada
    -> cifra byte 1
    -> aplica movimiento

Estado 2: matriz modificada otra vez
    -> cifra byte 2
    -> aplica movimiento
```

Esto significa que la posicion de un valor puede cambiar durante el proceso. Un byte que estaba en la fila 4, columna 10 podria estar luego en otra fila y columna debido a las rotaciones.

## 14. Movimientos de la matriz

Las mutaciones se inspiran en movimientos de un cubo de Rubik, adaptados a una matriz plana.

El sistema contempla seis tipos de movimiento:

| Movimiento | Interpretacion |
| --- | --- |
| `R` | Rotacion de columna hacia un sentido. |
| `L` | Rotacion de una columna reflejada en sentido contrario. |
| `U` | Rotacion de fila hacia un sentido. |
| `D` | Rotacion de una fila reflejada en sentido contrario. |
| `F` | Rotacion de un bloque de 8x8. |
| `B` | Rotacion de un bloque reflejado de 8x8. |

Las rotaciones no eliminan informacion. Solo cambian la ubicacion de los valores dentro de la matriz.

Ejemplo de rotacion de fila:

```text
Antes:
[91, 14, 203, 7]

Despues de rotar:
[7, 91, 14, 203]
```

El contenido sigue siendo el mismo, pero el orden cambio.

## 15. Como se decide cada movimiento

Los movimientos no se eligen al azar durante el cifrado. Se generan de manera deterministica a partir de la semilla y del indice del byte.

Esto es fundamental porque el destinatario debe poder reconstruir exactamente el mismo proceso sin que el emisor le envie la lista de movimientos.

Para cada byte se obtiene un frame:

```text
frame = movimiento + capa + cantidad + desplazamiento de fila + desplazamiento de columna
```

Ese frame responde preguntas como:

- Que fila, columna o bloque se movera despues de cifrar este byte.
- Cuantas posiciones se rotara.
- Cuanto se desplazara la coordenada del byte plano.

Como el frame depende de la semilla y de la posicion del byte en el mensaje, el receptor puede calcular los mismos frames en el mismo orden.

## 16. Ejemplo completo del cifrado de un mensaje corto

Supongamos el mensaje:

```text
HOLA
```

Primero se convierte a bytes:

```text
H -> 72
O -> 79
L -> 76
A -> 65
```

Luego se procesa byte por byte:

```text
Byte 0: 72
- Buscar 72 en la matriz inicial.
- Aplicar desplazamiento del frame 0.
- Obtener byte cifrado.
- Mutar la matriz.

Byte 1: 79
- Buscar 79 en la matriz ya modificada.
- Aplicar desplazamiento del frame 1.
- Obtener byte cifrado.
- Mutar la matriz.

Byte 2: 76
- Buscar 76 en la nueva matriz.
- Aplicar desplazamiento del frame 2.
- Obtener byte cifrado.
- Mutar la matriz.

Byte 3: 65
- Buscar 65 en la matriz actual.
- Aplicar desplazamiento del frame 3.
- Obtener byte cifrado.
- Mutar la matriz.
```

El resultado sera una secuencia de bytes cifrados. Esa secuencia se codifica como Base64 para incluirla dentro del payload.

## 17. Como se descifra

El descifrado usa la misma semilla para reconstruir la matriz inicial y la misma secuencia de frames.

La diferencia es que, al recibir un byte cifrado, el sistema invierte el desplazamiento:

```text
Cifrado:
posicion original -> desplazamiento -> posicion cifrada

Descifrado:
posicion cifrada -> desplazamiento inverso -> posicion original
```

Despues de recuperar cada byte plano, el receptor aplica la misma mutacion que aplico el emisor en ese punto. Esto mantiene ambos procesos sincronizados.

Es importante notar que el receptor no "deshace" la mutacion anterior. En cambio, avanza por los mismos estados de matriz:

```text
Emisor:   matriz 0 -> matriz 1 -> matriz 2 -> matriz 3
Receptor: matriz 0 -> matriz 1 -> matriz 2 -> matriz 3
```

Si los estados se mantienen alineados, el mensaje se recupera correctamente.

## 18. Por que se uso cifrado hibrido

El diseno hibrido se eligio porque combina ventajas de dos enfoques:

- RSA permite que solo el destinatario pueda recuperar la semilla.
- CHPSR permite cifrar el contenido completo del mensaje.

Si se usara solo RSA, el sistema seria limitado para mensajes largos y menos practico. Si se usara solo cifrado simetrico, ambos usuarios tendrian que compartir previamente una clave secreta. El enfoque hibrido evita ese intercambio manual de secretos.

En el proyecto, cada usuario publica su clave publica, pero conserva localmente su clave privada. Cualquier otro usuario puede cifrar una semilla para el, pero solo el destinatario puede descifrarla.

## 19. Payload del mensaje

El payload es el contenedor final que viaja por Telegram. Incluye todo lo necesario para que el destinatario pueda intentar descifrar el mensaje, excepto la clave privada.

Contiene:

- Version del protocolo.
- Nombre del algoritmo.
- Semilla cifrada con RSA.
- Mensaje cifrado con CHPSR.
- Huella del estado inicial de la matriz.
- Etiqueta HMAC de integridad.
- Identificador del emisor.
- Identificador del destinatario.

El payload se representa como texto:

```text
CHPSR1:<contenido_codificado>
```

Esto permite copiarlo, reenviarlo o incluirlo dentro de mensajes de Telegram sin depender de archivos adjuntos.

## 20. Aplicacion mediante bot de Telegram

El bot es la interfaz practica del proyecto. Permite usar el sistema sin ejecutar manualmente comandos de consola.

El flujo tipico es:

1. Usuario A inicia el bot.
2. Usuario A genera sus claves.
3. Usuario B inicia el bot.
4. Usuario B genera sus claves.
5. Usuario A envia un secreto a Usuario B.
6. Usuario B recibe un payload cifrado.
7. Usuario B responde al payload con el comando de revelado o pega el payload en el comando.
8. El bot muestra el texto descifrado solo a Usuario B.

La mejora de poder descifrar respondiendo al mensaje cifrado hace que la experiencia sea mas natural: el usuario no tiene que copiar manualmente el payload completo.

## 21. Seguridad incorporada

El proyecto incorpora varias decisiones orientadas a seguridad:

- Cada usuario tiene un par de claves RSA propio.
- La clave privada no se envia por Telegram.
- Cada mensaje usa una semilla simetrica temporal.
- La semilla se cifra con la clave publica del destinatario.
- El payload incluye el ID del destinatario para evitar descifrados por usuarios incorrectos.
- Se verifica integridad con HMAC-SHA256.
- Se incluye una huella del estado inicial de la matriz.
- Se usa Base64 URL-safe para transportar datos binarios como texto.

Estas medidas ayudan a proteger el flujo completo, no solo el algoritmo de cifrado.

## 22. Limitaciones

El proyecto tambien tiene limitaciones importantes:

- CHPSR es un algoritmo experimental, no un estandar criptografico auditado.
- La seguridad del sistema no debe evaluarse solo por lo complejo o visual que parezca el movimiento de la matriz.
- Si un usuario pierde su clave privada, no podra recuperar mensajes destinados a esa clave.
- Si una clave privada se expone, los mensajes cuya semilla pueda descifrarse con esa clave quedan comprometidos.
- El almacenamiento local de claves debe protegerse adecuadamente.
- Telegram sigue viendo que existe comunicacion entre usuarios, aunque no pueda leer el contenido cifrado por CHPSR.
- El sistema actual esta orientado a texto, no a archivos grandes o multimedia.

## 23. Fortalezas del planteamiento

Aunque no reemplaza algoritmos criptograficos estandar, el proyecto tiene fortalezas claras como propuesta academica y demostrativa:

- Presenta un flujo realista de cifrado hibrido.
- Integra criptografia con una aplicacion concreta de mensajeria.
- Tiene una separacion modular limpia.
- Permite explicar visualmente el proceso de cifrado.
- Usa una matriz de 16x16 que se relaciona naturalmente con los 256 valores de un byte.
- Introduce mutaciones para que el estado de cifrado evolucione durante el mensaje.
- Incluye controles de integridad y validacion de destinatario.

## 24. Idea de fondo del cifrado

La idea de fondo de CHPSR es transformar un mensaje no solo sustituyendo valores, sino moviendose dentro de un espacio que cambia continuamente.

En vez de pensar el cifrado como una tabla fija, se puede pensar como un tablero:

```text
Cada byte vive en una posicion.
Cada posicion puede desplazarse.
El tablero cambia despues de cada paso.
El receptor conoce como reconstruir el mismo tablero.
```

El valor cifrado no se obtiene directamente del byte original, sino de la posicion a la que se llega despues de aplicar un desplazamiento dentro de la matriz actual. Luego, la matriz muta, haciendo que el siguiente byte se procese bajo otro orden interno.

Por eso, el proceso depende de tres elementos:

- La semilla secreta.
- La posicion del byte dentro del mensaje.
- El estado mutable de la matriz.

Esta combinacion permite explicar el cifrado como una secuencia de estados:

```text
Mensaje:     H       O       L       A
Bytes:       72      79      76      65
Estado:      M0      M1      M2      M3
Frame:       F0      F1      F2      F3
Cifrado:     C0      C1      C2      C3
```

Cada `M` representa una matriz distinta y cada `F` representa el conjunto de instrucciones usado para ese byte. El resultado final no es solo producto del texto, sino del camino seguido por la matriz.

## 25. Conclusion

CHPSR integra un bot de Telegram, gestion de identidades, cifrado asimetrico, cifrado simetrico experimental, payload transportable e integridad de mensajes. Su aporte principal esta en proponer una forma visual y explicable de cifrado simetrico basada en una matriz mutable de 16x16.

El sistema permite demostrar de extremo a extremo como un mensaje pasa de texto plano a bytes, de bytes a valores cifrados, de valores cifrados a payload, y finalmente de payload a texto original en manos del destinatario correcto.

Como proyecto, su mayor valor esta en la combinacion entre aplicacion practica y explicacion conceptual del cifrado. Como mecanismo de seguridad real, debe tratarse con cautela y entenderse como una propuesta experimental que complementa, pero no reemplaza, los algoritmos criptograficos estandar y auditados.
