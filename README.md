# CHPSR

CHPSR es un prototipo académico de cifrado híbrido para mensajería en Telegram. Combina RSA-OAEP para proteger una semilla de sesión efímera con un motor simétrico propio inspirado en permutaciones tipo Rubik sobre una matriz de bytes `16 x 16`.

El sistema permite registrar identidades criptográficas locales, cifrar mensajes para otro usuario registrado, transportar el criptograma como texto seguro para Telegram y revelar el mensaje únicamente con la clave privada local del destinatario.

## Características

- Cifrado de semilla con RSA-OAEP usando `pycryptodome`.
- Motor CHPSR sobre bytes UTF-8, compatible con `Ñ`, tildes, signos y caracteres Unicode.
- Matriz Rubik `16 x 16` con mutación por cada byte procesado.
- Payload textual `CHPSR1` apto para Telegram.
- Integridad con HMAC-SHA256 para detectar alteración o truncamiento.
- Registro local SQLite de identidades Telegram.
- Bot asíncrono con `python-telegram-bot`.
- Pruebas unitarias para motor criptográfico, payload, identidades, mensajería, integridad y comandos del bot.

## Estructura

```text
chpsr/
  asymmetric.py       RSA-OAEP para encapsular semillas
  bot.py              Comandos del bot de Telegram
  chpsr.py            Motor híbrido CHPSR
  identity_store.py   Persistencia SQLite de identidades
  messaging.py        Orquestación de envío y revelado
  payload.py          Serialización CHPSR1
  rubik.py            Matriz y movimientos tipo Rubik
tests/
  test_*.py           Suite de pruebas
main.py               CLI del proyecto
requirements.txt      Dependencias
.env.example          Plantilla de variables de entorno
```

## Instalación

Requisitos recomendados:

- Python 3.11 o superior.
- Una cuenta de Telegram.
- Un bot creado con BotFather si se usará la integración Telegram.

Crear y activar un entorno virtual:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Instalar dependencias:

```powershell
python -m pip install -r requirements.txt
```

Crear el archivo de entorno local:

```powershell
Copy-Item .env.example .env
```

Editar `.env` y colocar el token real del bot:

```env
TELEGRAM_BOT_TOKEN=TU_TOKEN_DE_BOTFATHER
CHPSR_DATABASE_PATH=data/chpsr_identities.sqlite
CHPSR_PRIVATE_KEY_DIR=data/private_keys
CHPSR_DEFAULT_PRIVATE_KEY=private_key.pem
CHPSR_DEFAULT_PUBLIC_KEY=public_key.pem
```

`.env` contiene secretos locales y no debe subirse al repositorio. `.env.example` sí debe versionarse.

## Uso Por Consola

Generar un par RSA simple:

```powershell
python main.py keys
```

Cifrar un mensaje con una clave pública PEM:

```powershell
python main.py encrypt "Mensaje secreto con Ñ y tildes." --public public_key.pem --out payload.json
```

Descifrar un payload JSON local:

```powershell
python main.py decrypt payload.json --private private_key.pem
```

Registrar identidades simulando usuarios Telegram:

```powershell
python main.py register-identity 111 --username alice
python main.py register-identity 222 --username bob
python main.py list-identities
```

Crear un payload `CHPSR1` para un destinatario registrado:

```powershell
$wire = python main.py send-secret 111 bob "Mensaje secreto para Bob."
```

Revelar el mensaje como destinatario:

```powershell
python main.py reveal-secret 222 $wire
```

Nota para PowerShell: en consola es más cómodo usar `bob` en lugar de `@bob`, porque `@` tiene significado especial. En Telegram sí se usa normalmente `@usuario`.

## Uso Del Bot De Telegram

Iniciar el bot:

```powershell
python main.py run-bot
```

Cada usuario debe abrir conversación con el bot y ejecutar:

```text
/start
/generar_claves
```

El registro guarda la clave pública del usuario en SQLite y la clave privada local en la carpeta configurada por `CHPSR_PRIVATE_KEY_DIR`.

Enviar un mensaje secreto:

```text
/enviar_secreto @usuario_destino mensaje secreto con Ñ y tildes
```

El bot cifra el mensaje con la clave pública del destinatario y envía al chat del receptor un payload `CHPSR1`.

Revelar un mensaje:

```text
/revelar CHPSR1:...
```

También se puede responder directamente al mensaje cifrado con:

```text
/revelar
```

Si el payload fue alterado, truncado o no corresponde al usuario receptor, el sistema rechaza el descifrado con un error controlado.

## Comandos Del Bot

```text
/start              Inicializa la conversación con el bot
/help               Muestra comandos disponibles
/generar_claves     Genera y registra la identidad criptográfica local
/mi_clave           Muestra la huella de la clave pública registrada
/usuarios           Lista identidades registradas localmente
/enviar_secreto     Cifra y entrega un mensaje secreto
/revelar            Descifra un payload CHPSR1
```

## Pruebas

Ejecutar toda la suite:

```powershell
python -m unittest discover -s tests -v
```

Compilar el árbol para verificar errores de sintaxis:

```powershell
python -m compileall -q main.py chpsr tests
```

## Seguridad Y Alcance

CHPSR es un prototipo académico. Usa RSA-OAEP e HMAC-SHA256 como primitivas estándar para encapsulación e integridad, pero el algoritmo simétrico propio debe tratarse como experimental y no como reemplazo de cifradores autenticados modernos como AES-GCM o ChaCha20-Poly1305 en producción.