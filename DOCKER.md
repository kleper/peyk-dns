# Guía rápida de Peyk DNS con Docker

Esta guía explica cómo construir y ejecutar **Peyk DNS** (implementado en Rust) usando Docker y Docker Compose en menos de un minuto.

## Requisitos previos

- Docker Engine y Docker Compose v2 (`docker compose`).
- Acceso a internet saliente en UDP/TCP puerto `53` desde el contenedor para resolver desde los servidores raíz (sin reenviadores externos).
- *(Nota: si tu usuario no pertenece al grupo `docker`, antepón `sudo` a los comandos `docker compose`.)*

## 1. Arranque rápido

Desde la raíz del repositorio:

```bash
docker compose up -d --build
```

La imagen compila con **Rust 1.100.1** (Edition 2024) usando `lukemathwalker/cargo-chef:latest-rust-1-slim-bookworm` para cachear dependencias de Rust sin recompilarlas cuando solo cambia tu código, y ejecuta sobre `gcr.io/distroless/cc-debian12:nonroot` (~29 MB, sin shell ni herramientas innecesarias).

Por defecto:
- Escucha en `127.0.0.1:5354` (UDP y TCP) para no chocar con `systemd-resolved` (53) ni con mDNS (5353).
- Ejecuta como usuario sin privilegios (`nonroot`), sistema de archivos raíz en solo lectura (`read_only: true`), `cap_drop: [ALL]` y `no-new-privileges:true`.
- Viene con **DNSSEC (`dnssec validate`)**, **serve-stale (`24h`)**, **prefetch** y **QNAME minimisation** activados en [docker/peyk.conf](docker/peyk.conf).

Verifica el estado del contenedor y su `healthcheck`:

```bash
docker compose ps
docker compose logs -f peyk
```

## 2. Probar consultas DNS

Con `dig` (o `kdig` / `drill`):

```bash
dig @127.0.0.1 -p 5354 example.com
dig @127.0.0.1 -p 5354 +dnssec cloudflare.com
```

Para comprobar una respuesta local inmediata:

```bash
dig @127.0.0.1 -p 5354 localhost
```

## 3. Exponer en el puerto 53 o en la red local

Puedes cambiar la IP y el puerto publicados mediante variables de entorno sin editar [compose.yaml](compose.yaml):

```bash
PEYK_DNS_BIND=0.0.0.0 PEYK_DNS_PORT=53 docker compose up -d
```

> **Seguridad:** Por defecto, Peyk solo responde a direcciones loopback y rangos privados (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `fe80::/10`). Si necesitas permitir otras subredes, agrégalas con `allow <CIDR>` en [docker/peyk.conf](docker/peyk.conf). No uses `0.0.0.0/0` en una IP pública para evitar crear un resolvedor abierto.

## 4. Habilitar DNS cifrado poscuántico (DoT y DoH)

Peyk soporta TLS 1.3 con intercambio de claves híbrido poscuántico **X25519MLKEM768** (vía `rustls` + `aws-lc-rs`).

1. Coloca tu certificado y clave privada en `./docker/tls/tls.crt` y `./docker/tls/tls.key`.
2. Descomenta en [docker/peyk.conf](docker/peyk.conf):
   ```text
   dot 0.0.0.0:8853
   doh 0.0.0.0:8443
   tls-cert /etc/peyk/tls/tls.crt
   tls-key /etc/peyk/tls/tls.key
   ```
3. Descomenta los puertos `853:8853/tcp`, `443:8443/tcp` y el volumen `./docker/tls:/etc/peyk/tls:ro` en [compose.yaml](compose.yaml).
4. Reinicia el servicio:
   ```bash
   docker compose up -d
   ```

## 5. Operaciones en caliente (señales UNIX)

- **Recargar configuración (`SIGHUP`)** sin perder la caché (actualiza lista `allow`, tamaño de caché, secretos de cookies, certificados TLS y `nta`):
  ```bash
  docker compose kill -s HUP peyk
  ```
- **Ver contadores y estadísticas (`SIGUSR1`)**:
  ```bash
  docker compose kill -s USR1 peyk
  docker compose logs --tail=20 peyk
  ```
- **Vaciar la caché (`SIGUSR2`)**:
  ```bash
  docker compose kill -s USR2 peyk
  ```

## 6. Detener o limpiar

```bash
docker compose down
```

## Solución de problemas

- **El puerto ya está en uso en el host:** el puerto por defecto `5354` evita choques con `53` y mDNS (`5353`). Si necesitas otro puerto, usa `PEYK_DNS_PORT=1053 docker compose up -d` (o `PEYK_DNS_PORT=53` si el puerto 53 está libre).
- **Contenedor sin salida IPv6:** si tu entorno Docker no tiene enrutamiento IPv6 hacia internet, puedes añadir `-4` en `command` dentro de [compose.yaml](compose.yaml) o dejar que Peyk detecte automáticamente la conectividad IPv6 al iniciar.
- **Healthcheck manual dentro del contenedor:**
  ```bash
  docker compose exec peyk /usr/local/bin/peyk -healthcheck 127.0.0.1:5353
  ```
