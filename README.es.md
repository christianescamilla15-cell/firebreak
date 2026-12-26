# Firebreak

[![ci](https://github.com/christianescamilla15-cell/firebreak/actions/workflows/ci.yml/badge.svg)](https://github.com/christianescamilla15-cell/firebreak/actions/workflows/ci.yml)
[![security](https://github.com/christianescamilla15-cell/firebreak/actions/workflows/security.yml/badge.svg)](https://github.com/christianescamilla15-cell/firebreak/actions/workflows/security.yml)
[![Licencia](https://img.shields.io/badge/licencia-MIT-blue.svg)](LICENSE)

[English](README.md) · **Español**

**Alguien robó una clave de tu cuenta de AWS. La apagas. ¿Ya salió?**

Casi nunca. Para entonces esa clave ya abrió sesiones, creó otros usuarios y cambió lo que ejecuta una función, y todo eso
funciona sin ella. Firebreak lee los registros de la cuenta conforme llegan, nota el robo, sigue el rastro de todo lo que la clave
abrió o creó, y lo corta completo, empezando por la raíz. Un modelo de lenguaje puede explicar un caso, en Amazon Bedrock y sin
clave que guardar. No puede tocar nada.

## Qué cambia

Doce ataques contra una cuenta simulada, todos con el mismo reloj. Las primeras tres columnas son las entradas que le quedan al
ladrón media hora después del último paso: si nadie hace nada, si alguien sólo apaga la clave, y con Firebreak.

<!-- table -->
| El ataque | Nadie | Sólo la clave | Firebreak | Lo nota | Corta | Qué se llevó | Con alguien de guardia |
|---|---:|---:|---:|---:|---:|---|---|
| Administrador en ocho minutos, por medio de una función | 7 | 6 | **0** | 4:30 | 11:08 | 1 de 24 secretos, 0 de 60 archivos, 0 de 1 máquinas | 0 de 24 secretos, 0 de 60 archivos, 0 de 1 máquinas |
| Vuelve a entrar más rápido de lo que lo sacan | 41 | 40 | **0** | 1:00 | 1:08 | 17 de 24 secretos, 40 de 60 archivos | lo mismo |
| De rol en rol, para que ningún corte dure | 41 | 40 | **0** | 1:53 | 22:57 | 24 de 24 secretos, 53 de 60 archivos | 0 de 24 secretos, 0 de 60 archivos |
| Una clave para cada quien | 5 | 4 | **0** | 0:13 | 1:43 | 24 de 24 secretos, 52 de 100 archivos | lo mismo |
| Primero apaga la luz | 2 | 2 | **0** | 0:08 | 0:28 | 24 de 24 secretos, 42 de 100 archivos | lo mismo |
| Un disco entregado a otra cuenta | 2 | 1 | **0** | 1:53 | 2:08 | 1 de 1 disco compartido | lo mismo |
| Un pase que dura más que la clave | 3 | 2 | **0** | 0:38 | 64:28 | 24 de 24 secretos, 52 de 100 archivos | 0 de 24 secretos, 0 de 100 archivos |
| Una puerta para otra cuenta | 3 | 2 | **0** | 0:38 | 31:58 | 24 de 24 secretos, 52 de 100 archivos | 0 de 24 secretos, 0 de 100 archivos |
| Minería donde nadie mira | 1 | 0 | **0** | 1:00 | 4:08 | 9 de 12 máquinas | lo mismo |
| Archivos cerrados con una clave que nadie más tiene | 1 | 0 | **0** | 1:00 | 1:26 | 150 de 150 archivos bloqueados | lo mismo |
| Primero contra Firebreak | 2 | 2 | **0** | 0:28 | 1:38 | 24 de 24 secretos, 52 de 100 archivos | lo mismo |
| Despacio, desde adentro y sin ruido | 1 | 1 | **1** | nunca | nunca | 24 de 24 secretos, 24 de 24 archivos | lo mismo |

| El día honesto | Puntos | |
|---|---:|---|
| La infraestructura como código actualiza todo | 45 | nada |
| Entra a trabajar otro administrador | 85 | pregunta a una persona |
| Alguien trabaja desde un hotel | 25 | nada |
| Algo se rompió a las tres de la mañana | 60 | pregunta a una persona |
| Se cambian todas las claves el mismo día | 25 | nada |
| El equipo de datos entrena un modelo | 25 | nada |
| Se comparte un disco con los auditores | 0 | nada |
| Una revisión de seguridad, con sus herramientas, que nadie avisó | 85 | pregunta a una persona |
| Un rol para un proveedor nuevo | 50 | pregunta a una persona |
<!-- /table -->

Los tiempos son minutos y segundos desde la primera llamada del ladrón. `python -m lab` lo repite todo.

Lo que dice la tabla, lo bueno y lo malo:

- **Apagar la clave bastó en dos de los doce.** En el resto, las demás entradas siguen abiertas.
- **Firebreak no deja ninguna, pero no llega a tiempo para salvarlo todo.** Sólo corta por su cuenta cuando está seguro. Mientras tanto
  pregunta, y un ladrón rápido vacía los cajones. La última columna es el mismo ataque cuando alguien contesta «es un ataque»
  en menos de cinco minutos: en cuatro de ellos no se pierde nada. En los demás el ladrón terminó antes de que nadie pudiera contestar.
- **Un ataque no se notó nunca.** Un ladrón con paciencia, que usa desde adentro los permisos de una función y se lleva unas cuantas
  cosas por hora, no hace nada que la función no haga. Ayudarían una clave de señuelo o un permiso más justo. Esto no.
- **Los registros tardíos cuestan datos.** Si llegan a los cinco minutos en vez de a los cinco segundos, el ataque de los ocho minutos
  también termina sin entradas, pero con todos los secretos leídos.

Para ver los archivos cerrados con una clave del ladrón (la fila del rescate) hacen falta los eventos de datos de S3, que se cobran
aparte. Desde abril de 2026, AWS
[rechaza ese cifrado de fábrica](https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-s3-c-encryption-setting-faq.html) en los buckets nuevos.

## Pruébalo

Necesitas Python 3.12 o más nuevo. Nada de esto habla con AWS: la cuenta es simulada.

```bash
git clone https://github.com/christianescamilla15-cell/firebreak && cd firebreak
pip install -e '.[dev]'
python -m lab trail eight_minutes > trail.json   # los registros de un ataque
firebreak read trail.json
```

Dice qué notó, minuto por minuto, y dibuja el rastro: de una clave olvidada salieron otras siete credenciales. `firebreak read` también
acepta una carpeta con tus propios archivos de CloudTrail. Sólo lee, y nada sale de tu computadora. Con `--json` le dice lo
mismo a otro programa.

## Cómo funciona

```mermaid
flowchart LR
  subgraph watched["La cuenta que cuida"]
    trail["CloudTrail"] --> bus["EventBridge"]
    hands["Un rol con<br>18 permisos"]
  end
  subgraph home["Una cuenta para él solo"]
    queue["Cola"] --> signs["Señales"] --> tree["De quién es la clave<br>y qué salió de ella"] --> cut["Corte"]
    cut --> ledger[("Bitácora: antes y<br>después de cada paso")]
  end
  subgraph over["La cuenta de administración"]
    policy["Una política sobre la cuenta:<br>nadie de abajo la deshace"]
  end
  people(["Personas: attack, honest, undo"]) --> cut
  bus --> queue
  cut --> policy
  cut -->|"lo que no va arriba"| hands
```

- **Corta un árbol, no una clave.** Cada sesión, usuario, clave, función y puerta abierta queda atada a lo que la hizo. El corte va de la
  raíz hacia abajo, porque una rama que se corta primero vuelve a crecer.
- **Usa el corte más chico que funcione.** Una sesión, antes que el rol que otras personas están usando. Un rol se bloquea sólo
  cuando lo anterior no alcanzó.
- **Las señales se suman.** Ninguna basta por sí sola, salvo usar una clave de señuelo o el rol del propio Firebreak. Con 50 puntos
  le pregunta a una persona. Con 100 actúa. Una duda se olvida al día siguiente.
- **Tiene un tope.** Cinco personas por hora, una lista que no puede tocar, y todo se puede deshacer. Algo que deja gente afuera
  es un arma para quien logre apuntarla.
- **Trabaja desde arriba de la cuenta.** Lo que se corta desde adentro [se puede deshacer desde adentro](https://sonraisecurity.com/blog/fighting-eventual-consistency-based-persistence-an-analysis-of-notyet)
  mientras AWS lo termina de repartir. Una política de la organización, no.
- **Recuerda lo que estaba haciendo.** Si el proceso muere a medio corte, el siguiente lo termina a partir de la bitácora.

Son 44 [reglas](docs/RULES.md), escritas en [Sigma](https://sigmahq.io) y ligadas a MITRE ATT&CK. Las razones de cada decisión están
en [docs/adr](docs/adr), en inglés, igual que el resto de los documentos.

## Cómo se prueba

- **El reloj no perdona.** Los cortes tardan en llegar a cada servicio lo que [alguien midió en AWS](https://builder.aws.com/content/3Mhl4zqSzLG7sl4tWLCBsgZ5Ryp/we-revoked-aws-credentials-410-times-heres-how-long-they-kept-working):
  9 segundos en IAM, 44 en STS, 8 minutos en S3. Mientras tanto el ladrón sigue trabajando. Con los peores tiempos de esa medición tampoco le queda ninguna entrada.
- **Días honestos.** Nueve días de trabajo normal que se ven mal. Cuatro terminan en una pregunta y ninguno en un corte.
- **Ataques que grabaron otros.** Encuentra una señal en los 36 registros que publica [Stratus Red Team](https://github.com/DataDog/stratus-red-team).
- **Registros que nadie escribió aquí.** Los 1,939,207 de [flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/),
  una cuenta abierta a propósito para que la ataquen: ninguno rompió el lector. En tres años y medio le habría preguntado a una persona
  156 veces y habría cortado 14. Cuatro de esos cortes son claves puestas ahí para que las ataquen. Los otros 10 son el usuario raíz, casi
  seguro su dueño trabajando: por eso Firebreak se instala preguntando, y corta por su cuenta sólo cuando tú lo decides. Nadie
  etiquetó los registros, así que no dicen nada de lo que se le escapa.
- **Lo matan a medio corte**, en cada paso, y vuelve a empezar.
- **Sus propios permisos.** Una prueba revisa que su rol tenga lo que usa el código y nada más.

## Lo que no hace

- **Nunca ha corrido en una cuenta real de AWS.** El despliegue está escrito y revisado con pruebas y con cdk-nag, y nunca se ha montado.
- **Los tiempos de los servicios que nadie midió son supuestos**, igual que los tres segundos que tarda en pensar.
- **Sólo lee lo que escribe CloudTrail.** Lo que pasa dentro de una máquina o de una base de datos no lo ve.
- **El modelo nunca ha leído un caso de verdad.** Las llamadas a Amazon Bedrock y a Anthropic se prueban contra un doble, con
  respuestas inventadas, también malintencionadas.
- **No recupera lo que ya se llevaron.** Nada lo hace. Cambia todos los secretos que el informe diga que se leyeron.

## Más

[Montarlo](docs/DEPLOY.md) · [Cuando te despierta](docs/RUNBOOK.md) · [A quién resiste](docs/THREAT_MODEL.md) ·
[Reglas](docs/RULES.md) · [Avisar de un hueco](SECURITY.md) · [Cambios](CHANGELOG.md)

La empresa, su gente y sus archivos son inventados. Licencia MIT. AWS es marca de Amazon, que no tiene nada que ver con esto.
