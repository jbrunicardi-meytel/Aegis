# Informe de incorporación — Aegis Community Edition

> Instantánea de solo lectura tomada el **2026-11-19** sobre la rama `develop`.
> No se editó código, no se instalaron dependencias y no se arrancó el servidor.
> Este documento es evidencia, no una propuesta de cambios. Las decisiones de producto,
> dependencias y arquitectura quedan pendientes de revisión del equipo.

---

## 1. Método

- `AGENTS.md` (raíz) sigue siendo la **plantilla Meytel sin completar** (`AGENTS.md:7` pide rellenar
  propósito, arquitectura, comandos y límites). Está en `.gitignore:84`, junto con `opencode.jsonc`
  y `.opencode`.
- Instrucciones específicas vigentes:
  - `cmd/AGENTS.md`: no usar `make`; `go build` directo; localizar Go en env/GOPATH; compilar por
    defecto para **linux/amd64**; solo `aegis-server`; flags `-buildvcs=false -trimpath -ldflags "-s -w"`.
  - `web/AGENTS.md`: localizar npm en variables de entorno; en Windows también `NVM_HOME`.
  - `web/admin/README.md`: template genérico React + TypeScript + Vite + Oxlint.
- `codebase-memory-mcp` fue indexado el 2026-11-19 (`full`, 9.103 nodos / 32.049 aristas, estado
  `ready`, watch activo). Ver §9 para cobertura y límites del índice.
- Sin binario `git` en el entorno: no hay historial, diff ni estado de tracking verificable.
  `.git/HEAD` → `refs/heads/develop`.

## 2. Stack

| Capa | Estado | Evidencia |
|---|---|---|
| Backend | Go 1.25.0 (toolchain local 1.27.4) | `go.mod:3` |
| Frontend admin | React 19 + Vite 8 + TS 6 + Carbon + Oxlint + Sass (61 `.tsx` / 8 `.ts`) | `web/admin/package.json:6-33`, `web/admin/vite.config.ts` |
| UI pública/antibot | TypeScript → `web/public/js` (`public:build`) | `package.json:15`, `web/public/src/*.ts` |
| Base de control | PostgreSQL (obligatoria) | `cmd/aegis-server/main.go:203-220` |
| Analítica | PostgreSQL por defecto; ClickHouse opcional con fallback | `internal/infra/storage/clickhouse.go:39-80`, `postgres_analytics.go` |
| Sesiones | Redis opcional; in-memory por defecto | `internal/core/admin/session/store.go:17-44` |
| WAF | Coraza v3 + OWASP CRS 4.25.1 vendorizado | `go.mod:10`, `data/rules/crs-manifest.json` |
| UI embebida | `//go:embed all:dist` sobre `web/admin/dist` | `web/admin/embed.go:10-23` |
| Infra | Docker distroless, systemd, Kubernetes, Windows | `Dockerfile`, `packaging/` |

## 3. Comandos documentados y ejecutados

**Documentados**: `go build -buildvcs=false -trimpath -ldflags "-s -w"` (linux/amd64, `cmd/AGENTS.md`),
`npm --prefix web/admin run build|typecheck|dev|lint`, `npm ci` en `web/admin`,
`npm run admin:build|admin:typecheck|admin:verify`, `make build|run`,
`docker compose up -d [--profile clickhouse]`, `aegis run -c config.yaml`, CI `go test ./...`.

**Ejecutados (solo lectura):**

| Comando | Resultado |
|---|---|
| `go build ./...` | exit 0 |
| `go vet ./...` | exit 0 |
| `go test ./...` | exit 0 — `storage`, `trafficbasic`, `wafbasic` ok; resto sin tests |
| `GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "-s -w" ./cmd/aegis-server` | exit 0 |
| `npm run admin:verify` | exit 0 (solo `geo:guardrails`) |
| `node scripts/prod-clean-audit.mjs` | exit 1 — `.vscode/settings.json` |
| `go version` / `node -v` / `npm.cmd -v` / `docker --version` | 1.27.4 / v26.13.1 / 11.20.0 / 29.6.1 |
| `git`, `make` | no existen en el entorno |

**No ejecutados**: `npm ci`, `npm run build`, `make`, `docker compose up`, `aegis run`,
`npm run admin:typecheck` (tsc `-b` escribe `.tsbuildinfo`).

## 4. Deltas frente a la pasada anterior

**Corregido**

1. El árbol compila y pasa `vet`/`test` (antes fallaba `internal/infra/telemetry` con 12 errores).
2. CSRF añadido a `challenge` y `reputation` (`internal/core/admin/server.go:451-452`).
3. `access_control_guard.go` ya no es no-op: impone permisos por método/path.
4. `server.admin.host` por defecto y en `config.yaml` → `127.0.0.1`.
5. PostgreSQL de control en 5433, alineado con `docker-compose.yml`.
6. Retención de analítica conectada (`runRetentionWorker`, ticker 6 h).
7. Frontend reproducible: proyecto Vite propio, `admin:build` delega, Dockerfile con stage
   `ui-builder`, `embed all:dist`. La app DOM antigua desapareció.
8. Analítica sobre PostgreSQL; ClickHouse tras `profiles: [clickhouse]`; README y `.env.example`
   actualizados.
9. `.env.example` ya no incluye el keyset de licencia.
10. KPI rollups con escritor (worker cada minuto + backfill al arranque).
11. Tests nuevos en `wafbasic` y `trafficbasic`; versión 1.1.0.

**Nuevo o empeorado**

1. `config.yaml` usa `server.port: 8088`; Compose publica 8080 y el README documenta 8080.
2. `config.yaml` introduce `server.environment: production`, clave que el loader no conoce.
3. `config.yaml` ya no trae bloque `sections:` (config de secciones vía PostgreSQL + defaults de código).
4. La analítica comparte el `pgxpool` del control-plane por defecto (misma BD, rol y 50 conexiones).
5. El cliente React llama secciones no compiladas en community (`bot_protection`, `api_security`,
   `access_control`) → 404.
6. `csrf_token` se persiste en `localStorage` dentro de `aegis_admin_session`.

**Abierto que persiste**: `MaxBytesHandler` 1 MiB frente a import de 20 MiB; `/api/system/update/check`
y `/api/sections/all/stats` sin permiso; `/tester/` inexistente; primer admin sin work-limiter;
sin anti-replay TOTP; Compose con contraseña `admin`; `admin_port: 9090` sin uso; `paranoia_level`
inerte; `AGENTS.md` raíz como plantilla.

## 5. Tabla consolidada

### Build, tooling y verificación

| # | Hecho o duda | Evidencia | Estado |
|---|---|---|---|
| B1 | Backend compila; `build`/`vet`/`test` verdes | ejecución | Ejecutado |
| B2 | `go build` necesita la UI compilada antes (`embed all:dist`) | `web/admin/embed.go:10`, `Dockerfile:20-21` | Ejecutado + leído |
| B3 | El cross-compile documentado funciona tal cual | `cmd/AGENTS.md:5-7` | Ejecutado |
| B4 | `admin:build` = `tsc -b && vite build` en `web/admin`; requiere `npm ci` ahí | `package.json:7`, `web/admin/package.json:8` | Leído |
| B5 | `web/admin/node_modules` presente con vite; `dist/assets` 94 ficheros; no existe `dist/js` | listado | Ejecutado |
| B6 | `admin:verify` ya no ejecuta el audit de artefactos; el audit falla por `.vscode/settings.json` | `package.json:11`, `scripts/prod-clean-audit.mjs:17-35` | Ejecutado |
| B7 | CI solo en tags `v*`; no hay workflow de PR | `.github/workflows/release.yml:3-6` | Leído |
| B8 | Sin linter/formatter Go (Oxlint solo en frontend) | grep; `web/admin/package.json:10` | Leído |
| B9 | `git` y `make` ausentes; npm solo vía `npm.cmd`/`NVM_HOME` | ejecución | Ejecutado |

### Configuración y arranque

| # | Hecho o duda | Evidencia | Estado |
|---|---|---|---|
| C1 | `server.port: 8088` vs Compose/README 8080 | `config.yaml:27`, `docker-compose.yml:81`, `README.md:125` | Leído |
| C2 | Admin en `127.0.0.1:8081`; `admin_port: 9090` sin uso | `config.yaml:17-22`, `admin/server.go:643` | Leído |
| C3 | `AEGIS_ADMIN_PASSWORD` solo obligatoria si `setup_completed: false` | `loader.go:689-700, 851-857` | Leído |
| C4 | Con `setup_completed: true` y 0 usuarios, el bootstrap falla y no se sirve setup | `admin/server.go:210-259, 631-648`, `config.yaml:20` | Leído (lógica) |
| C5 | Sin `upstream:` arranca y responde 502 genérico | `proxy.go:866-868, 960-982` | Leído + inferencia runtime |
| C6 | Sin `sections:` aplican defaults de código + documentos PostgreSQL | `config.yaml:1-80`, `registry.go:70-88` | Leído |
| C7 | `server.environment` no existe en el loader | grep `loader.go` | Leído |
| C8 | Compose: contraseña admin por defecto `admin`, publica `8081:8081` | `docker-compose.yml:73, 80-82` | Leído |
| C9 | Postgres Compose en 5433, alineado con `config.yaml` | `docker-compose.yml:13`, `config.yaml:69` | Leído |
| C10 | `--profile clickhouse` activa ClickHouse | `docker-compose.yml:25-26`, `README.md:163` | Leído |
| C11 | `ensureLocalPostgres` puede lanzar `pg_ctl` sobre `data/pgdata` | `cmd/aegis-server/local_db.go:19-98` | Leído |
| C12 | README exige Go 1.22 y Node 18+; `go.mod` pide 1.25 y Docker usa Node 22 | `README.md:203-204`, `go.mod:3`, `Dockerfile:2` | Leído |

### Seguridad del panel

| # | Hecho o duda | Evidencia | Estado |
|---|---|---|---|
| S1 | Argon2id (64 MB, t=3, p=2), comparación constante | `core/user/password.go:27-66` | Leído |
| S2 | Sesión SCS 24 h, HttpOnly, SameSite=Lax, `Secure` por config; in-memory salvo Redis | `admin/session/store.go:17-44` | Leído |
| S3 | CSRF por token de sesión en métodos mutantes; cubre challenge/reputation | `middleware/auth.go:123-150`, `server.go:451-452` | Leído |
| S4 | Permisos desde sesión, no de BD por petición | `middleware/rbac.go:63-79` | Leído |
| S5 | Limitadores login 20/min, reset 10/15min, MFA 5/5min, en memoria | `admin/server.go:86-88` | Leído |
| S6 | `/api/system/update/check` solo auth; `/api/sections/all/stats` solo auth | `server.go:457`, `app/sections.go:81-85` | Leído |
| S7 | Límite global de body 1 MiB frente a import de 20 MiB | `server.go:675`, `config_import_archive.go:18` | Leído |
| S8 | Primer admin público, sin prueba de posesión y con Argon2id sin work-limiter | `server.go:390-397`, `handlers/setup.go:203, 298-312` | Leído |
| S9 | Sin anti-replay de TOTP | `handlers/mfa.go:129,187,252` | Leído (explorador) |
| S10 | Reset por email: token 32 B, SHA-256, 15 min, consumo atómico, URL desde `public_base_url` | `handlers/auth_reset.go:20-51,110,163` | Leído (explorador) |
| S11 | `aegisctl` muta identidad vía PostgreSQL directo, fuera de la API | `internal/operatorcli/identity.go:36-128` | Leído (explorador) |
| S12 | `/tester/` sirve `./web/tester`, inexistente | `server.go:328` | Leído |

### Frontend React

| # | Hecho o duda | Evidencia | Estado |
|---|---|---|---|
| F1 | React 19 + Vite 8, hash-routing manual, ~45 páginas lazy | `src/main.tsx:8`, `App.tsx:11-49, 467-608` | Leído (explorador) |
| F2 | No queda app DOM legacy en `src` ni imports residuales | glob/grep de `src` | Leído + ejecutado |
| F3 | CSRF en memoria (`cachedCsrfToken`), enviado como `X-CSRF-Token` | `services/api.ts:77, 139-176` | Leído |
| F4 | `csrf_token` se persiste en `localStorage` dentro de `aegis_admin_session` | `context/AuthContext.tsx:24,81,200,224`, `types/index.ts:1057` | Leído |
| F5 | El cliente llama secciones no compiladas en CE → 404 | `services/api.ts:4417-5946`, `app/bundle.go:58-70` | Leído |
| F6 | Sin `dangerouslySetInnerHTML`/`eval`/`new Function`; logs WAF como texto | grep global, `components/events/*` | Leído |
| F7 | `window.open(download_url)` sin `noopener` en update-check | `pages/SettingsPage.tsx:1677` | Leído |
| F8 | Google Fonts en runtime; CSP del panel permite jsdelivr aunque el bundle no lo usa | `web/admin/index.html:8-10`, `middleware/security.go:19-26` | Leído |
| F9 | `leaflet`/`@types/leaflet` declarados sin import | `web/admin/package.json:18-20` | Leído |
| F10 | Favicon roto: apunta a `./images/favicon.svg` con `public/images/` vacío | `dist/index.html:5` | Leído |
| F11 | `base: './'` funciona por el strip de `admin/`/`react/`; deep-link sin prefijo y subpath son frágiles | `vite.config.ts:10`, `server.go:287-321` | Leído + inferencia |
| F12 | Nav `settings-license` sin `case` → cae al default | `App.tsx:205, 606-607` | Leído |

### Analítica

| # | Hecho o duda | Evidencia | Estado |
|---|---|---|---|
| A1 | Comparte el mismo `pgxpool` y BD del control por defecto; `MaxOpenConns: 20` solo aplica a `database/sql` | `postgres_analytics.go:26-62, 69-156`, `control_postgres.go:50-55` | Leído (explorador) |
| A2 | Pool separado solo con host + BD + secret propios; si falla, degrada en silencio al de control | `postgres_analytics.go:82-92, 137-147` | Leído (explorador) |
| A3 | Esquema PG: `access_events`, `section_events`, `waf_events`, `security_events`, `endpoints`, `schemas` + shims | `postgres_analytics.go:158-405` | Leído (explorador) |
| A4 | Migraciones PG sin advisory lock (riesgo multi-instancia) | `postgres_analytics.go` vs `configstore/store.go:111` | Leído (explorador) |
| A5 | Traductor CH→PG sin tests ni validador; lo no soportado falla y descarta el lote | `postgres_analytics.go:486-556`, `clickhouse.go:578-603` | Leído (explorador) |
| A6 | Retención cada 6 h, pero `MaxAnalyticsRetentionDays = 30` hace inerte otro valor | `database.go:18-19, 99-104, 125-127`, `clickhouse.go:391-401` | Leído (explorador) |
| A7 | KPI rollups con worker por minuto + backfill completo al arranque sobre el pool de control | `kpi_rollups.go:386-421`, `main.go:219-225` | Leído (explorador) |
| A8 | `/api/health` "Analytics" es estático (no re-ping) | `main.go:547-555` | Leído (explorador) |
| A9 | `droppedEvents` solo cuenta desbordamiento de canal, no fallos de escritura; sin gauge Prometheus | `clickhouse.go:791-843` | Leído (explorador) |
| A10 | ClickHouse sigue soportado y seleccionable, sin tests del driver | `go.mod:6`, `database.go:84-95`, `traffic_events_test.go` | Leído (explorador) |

### WAF y plano de datos

| # | Hecho o duda | Evidencia | Estado |
|---|---|---|---|
| W1 | Pipeline: identidad → telemetría → ruta → reglas BD → traffic → waf → http → proxy | `cmd/aegis-server/main.go:562-586` | Leído |
| W2 | `paranoia_level` se escribe en `tx.paranoia_level`; CRS 4.25.1 solo usa `tx.blocking/detection_paranoia_level` | `wafbasic/section.go:325`, `data/rules/crs/REQUEST-901-INITIALIZATION.conf:123,525` | Leído + grep |
| W3 | `anomaly_threshold` sí es efectivo | `wafbasic/section.go:326`, `REQUEST-901:76-93` | Leído |
| W4 | El bypass de whitelist salta `waf_core`, no `http_security` | `trafficbasic/section.go:475-479` | Leído (explorador) |
| W5 | Reglas de BD con allowlist y validación fuerte; escritura solo por API admin | `handlers/bot_rules_api.go:17-120`, `rules/store.go:238-387,495-519` | Leído (explorador) |
| W6 | CRS 4.25.1 vendorizado con checksums y licencia | `data/rules/crs-manifest.json`, `CRS-LICENSE.txt` | Leído |
| W7 | Si falta CRS, el WAF arranca solo con directivas inline | `wafbasic/section.go:352-377` | Leído |
| W8 | `trusted_proxies` desactivado en `standalone`; mal configurado permite suplantar IP | `loader.go:307,814`, `realip.go:256-377` | Leído |

### Edición, licencias y distribución

| # | Hecho o duda | Evidencia | Estado |
|---|---|---|---|
| E1 | Gating por tags `!professional && !enterprise`; el overlay no está en el repo | `init_community.go:1`, `app/bundle.go:33,44` | Leído |
| E2 | `go.mod:94` contiene `go.mod.enterprise` como comentario con versiones superadas | `go.mod:94` vs `go.mod:6-31` | Leído |
| E3 | Sin licencia activada no hay egress (Refresh sale por `activationID == ""`) | `licensing/manager.go:330-338` | Leído |
| E4 | Con licencia: lease cada 5 min ± jitter; `runtime_id` = hash de installationID+hostname+machine-id | `manager.go:84-86,572-585`, `state.go:59-66` | Leído (explorador) |
| E5 | Updater: keyset certificado → JWT EdDSA → sha256 → `--build-info` → health-check, con rollback | `release_daemon.go:114-182,234-303,757-768` | Leído (explorador) |
| E6 | Requiere root/SYSTEM y usa `systemctl`/`docker`/Scheduled Task | `release_daemon_linux.go:21-23`, `release_daemon_windows.go:40-43` | Leído (explorador) |
| E7 | `license.api_url: ""` cae al default `https://license.divinelab.io` | `config.yaml:9`, `init_community.go:56-59` | Leído |

## 6. Límites de confianza

1. **Admin loopback por defecto** (`127.0.0.1:8081`), pero Compose lo publica y usa contraseña
   por defecto `admin`: el despliegue de ejemplo sigue siendo el punto débil.
2. **Primer admin**: público, sin prueba de posesión y con Argon2id sin límite de concurrencia.
3. **Configuración = ejecución**: `system:config` cambia config, importa, activa licencia y lanza
   actualizaciones firmadas.
4. **Datos de tráfico y transaccionales comparten BD y rol** por defecto (analítica sobre el pool
   de control).
5. **`localStorage` guarda `csrf_token`** junto a la sesión del panel.
6. **Updater** es el componente con más privilegio (root + socket + manifiesto firmado).

## 7. Preguntas antes de editar

**Bloqueantes**

1. `server.port: 8088` vs Compose/README 8080: ¿cuál es el puerto canónico?
2. ¿El overlay comercial (`BundleFactory`, `bot_protection`/`api_security`/`access_control`) existe
   fuera del repo? Sin él, esas pantallas devuelven 404.
3. ¿Se corrige `.vscode/settings.json` o se retira del árbol? Rompe `prod-clean-audit`.
4. ¿Se elimina `server.environment` o se implementa en el loader?

**Producto y configuración**

5. ¿Compose debe mantener `admin` como contraseña por defecto y publicar 8081?
6. Con `setup_completed: true` y sin usuarios, ¿el arranque debe fallar explícitamente?
7. ¿Se retira `admin_port: 9090`?
8. ¿README/LICENSE deben reflejar el stack React y Node 22?

**Seguridad**

9. ¿El límite global de 1 MiB es intencional frente al import de 20 MiB?
10. ¿`/api/system/update/check` y `/api/sections/all/stats` deben exigir permiso?
11. ¿Se saca `csrf_token` del objeto persistido en `localStorage`?
12. ¿Work-limiter en el setup inicial y anti-replay de TOTP?
13. ¿`window.open` del update-check debe usar `noopener`?

**Datos**

14. ¿La analítica debe compartir el `pgxpool` de control por defecto o tener pool/rol propio?
15. ¿El cap de retención en 30 días es intencional? Hoy `AEGIS_ANALYTICS_RETENTION_DAYS` es inerte
    salvo 30.
16. ¿Migraciones de analítica sin advisory lock con arranque multi-instancia?
17. ¿El backfill completo de KPI rollups al arranque sobre la BD compartida es aceptable?
18. ¿`/api/health` debe re-ping de analítica y `droppedEvents` contar fallos de escritura?
19. ¿`paranoia_level` debe mapearse a `tx.blocking_paranoia_level`?

**Distribución**

20. ¿Se limpia `go.mod:94` (bloque enterprise comentado y desactualizado)?
21. ¿`leaflet` y el permiso `cdn.jsdelivr.net` en la CSP son restos a retirar?
22. ¿Favicon roto (`./images/favicon.svg`) y nav huérfano `settings-license`?

## 8. No verificado

- `npm ci` + `npm run build` / `admin:typecheck` (escriben en `dist` y `.tsbuildinfo`).
- `make`, `docker compose up`, `aegis run` (no disponibles o mutan estado).
- Ejecución real de las consultas traducidas ClickHouse→PostgreSQL y del borrado de retención.
- Comportamiento runtime del 502 sin upstream, circuit breaker, rate limiter y bypass de whitelist.
- Cookies efectivas de `LoadAndSave` y verificación criptográfica de firmas Ed25519.
- Esquema SQL de `users` (¿`UNIQUE` en username/email?) para carrera multi-réplica.
- Cualquier afirmación sobre historial git (no hay binario `git`).

## 9. Estado del índice de Codebase Memory

| Dato | Valor |
|---|---|
| Proyecto | `D-Code-Aegis` |
| Raíz | `D:/Code/Aegis` |
| Modo | `full` |
| Nodos / aristas | 9.103 / 32.049 |
| Generación | `2026-11-19T12:19:17Z` |
| Watch | Activo (poll 5 s) |
| Rama | `-` (sin git, no registrada) |

Cobertura y límites:

- `parse_partial` (3): `Dockerfile:29-54`, `scripts/build-release.ps1:58-62`,
  `web/admin/src/index.scss` (varias líneas). Usar `grep` en esos rangos.
- `parse_unusable` (56): todo el CRS (`.conf` de SecLang) en `data/rules/crs/` y `rules/crs/`.
  El grafo no parsea DSL ModSecurity.
- No indexado por diseño: `.git`, `.opencode`, `.vscode`, `bin`, `web/admin/dist` e imágenes
  de `docs/`.
- **`AGENTS.md` y `cmd/AGENTS.md` quedan fuera del índice** porque `.gitignore:84` ignora
  `AGENTS.md` y el patrón se hereda.
- Validación: `search_graph(name_pattern=".*InitAnalytics.*")` resuelve
  `internal.infra.storage.InitAnalytics` (`internal/infra/storage/clickhouse.go:42-80`).

Recordatorio: el índice es señal *best-effort*; toda afirmación material debe contrastarse con
la fuente antes de editar.
