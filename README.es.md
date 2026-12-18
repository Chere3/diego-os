<div align="center">

<img src="docs/assets/hero.svg" alt="Diego OS" width="100%">

# Diego OS

**Un registro personal: una sola bitácora cifrada de eventos de salud, dinero, aprendizaje y hogar. La leemos yo, mis agentes y Claude; nadie puede escribir a través de ella.**

[English](README.md) · [Capturas](#capturas) · [Arquitectura](#arquitectura) · [Seguridad](#seguridad-por-diseño) · [Inicio rápido](#inicio-rápido) · [Documentación](#documentación)

</div>

---

## Por qué

Mis datos vivían en una docena de lugares: el reloj, el banco, una app de finanzas self-hosted, el Canvas de la universidad, un enchufe inteligente, el cepillo de dientes, una app para practicar inglés y varios agentes. Cada uno respondía una pregunta distinta. Ninguno podía decirme cómo fue realmente un día.

Diego OS junta todo en **una bitácora de eventos en Postgres**, a la que solo se le agregan cosas, mediante adaptadores pequeños y deterministas. Esa bitácora se lee **solo en modo lectura** desde tres lugares:

- **Hermes Agent**, mi agente personal siempre encendido: briefs de mañana y noche, vigilantes, y entrega por WhatsApp y Alexa.
- **Claude**, con un conector MCP remoto en claude.ai y un servidor MCP local por stdio.
- **Yo**, con un panel web que solo existe dentro de mi tailnet.

Leer los datos no fue lo difícil. Lo difícil fue garantizar que **ningún lector pueda escribir, filtrar datos ni obedecer lo que lee**. De eso trata la mayor parte de este repositorio.

> Este repositorio reemplaza a [`hermes-automation-stack`](https://github.com/Chere3/hermes-automation-stack), que quedó archivado. Esas automatizaciones ahora leen de Diego OS en lugar de que cada una extraiga sus propias fuentes.

## Capturas

Salen del demo incluido (`scripts/demo.py`), que sirve datos inventados. Nada de esto es real.

| | |
|---|---|
| ![Inicio](docs/assets/screenshots/inicio-dark.png) | ![Salud](docs/assets/screenshots/salud-dark.png) |
| **Inicio:** estado de cada fuente, hoy, ayer y la tarjeta mensual. | **Salud:** pasos, sueño principal, regularidad al despertar y cardio. Un día sin dato es un hueco, nunca un cero. |
| ![Finanzas](docs/assets/screenshots/finanzas-light.png) | ![Sueño × Tenaz](docs/assets/screenshots/cruce-dark.png) |
| **Finanzas:** gasto, ingreso y ahorro neto por mes, con la clasificación de la propia app. | **Sueño × Tenaz:** una fuente que aún no está conectada se muestra como ausente, no como cero. |

## Arquitectura

<img src="docs/assets/architecture.svg" alt="Arquitectura de Diego OS" width="100%">

- **Adaptadores:** uno por fuente. Upserts idempotentes por hash de contenido, procedencia en cada evento, borrado lógico y conciliación. El rol escritor no tiene `DELETE` ni `TRUNCATE`.
- **Almacén:** Postgres 16 en un contenedor sin root, dentro de un volumen LUKS2. Roles separados de dueño, escritor y lector.
- **Servidor MCP:** `diego-os-mcp` por stdio, sin puertos. 11 herramientas nativas de solo lectura, 6 recursos y 4 prompts.
- **Gateway de MCPs:** suma servicios vivos de solo lectura (dinero, Teams, correo de Proton, Oral-B, Hermes, Alexa, Kasa) bajo una sola regla de publicación, con atestación del backend.
- **MCP remoto:** para claude.ai, por Tailscale Funnel, con OAuth 2.1 y RFC 8707, bitácora sellada, y Landlock más seccomp.
- **API y panel:** solo GET, en loopback, con bearer y una CSP estricta.
- **Operación:** un vigilante silencioso, respaldos cifrados con `age` y una prueba de restauración cada noche, y una tarjeta mensual con metas en lugar de puntajes.

Recorrido detallado (en inglés): **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## Seguridad por diseño

<img src="docs/assets/security-layers.svg" alt="Capas por las que pasa una llamada remota" width="100%">

*"Quiero que sea imposible para un atacante leer los registros aunque estén expuestos."*

- **Solo lectura por construcción.** No existe ninguna herramienta de escritura. Para publicarse, una herramienta debe estar en la allowlist, estar ofrecida en ese momento, tener `readOnlyHint: true` y un nombre que no parezca de escritura.
- **Backends atestiguados.** Hay tres mecanismos: `launcher` (Landlock + seccomp, con sondas), `imap-proxy` y `external-file` (un verificador fuera de banda). Si la evidencia vence, el namespace se apaga.
- **Bitácora sellada.** Cada llamada se cifra con `age` hacia una llave cuya privada no está en el servidor. Si no se puede sellar, no se atiende.
- **El texto de terceros es dato, nunca instrucción.** `drop_keys` quita tokens e identificadores de dispositivo a cualquier profundidad.
- **Ausente ≠ cero.** No hay puntajes ni alertas por valores de salud.

## Inicio rápido

Necesitas Python 3.12 y podman o docker.

```bash
git clone https://github.com/Chere3/diego-os.git && cd diego-os
python3.12 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python scripts/demo.py      # panel con datos sintéticos en http://127.0.0.1:18794/os/
.venv/bin/pytest                      # cada corrida usa su propio Postgres efímero
```

`deploy/` es mi despliegue real, con los valores personales sustituidos por placeholders. Úsalo como ejemplo para adaptar, no como instalador.

## Documentación

Los documentos de diseño están en [`docs/diego-os/`](docs/diego-os): cifrado, fuentes, operación, tarjeta mensual, respaldos, vigilante, panel, briefs, gateway y MCP remoto.

## Licencia

[MIT](LICENSE) © 2026 Chere3
