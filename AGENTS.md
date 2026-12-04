# Instrucciones de desarrollo Meytel

Integra estas reglas con las instrucciones existentes del repositorio. No elimines convenciones, restricciones, instrucciones de seguridad, documentación de memoria ni acuerdos locales.

Este archivo contiene instrucciones compartidas del proyecto. Los perfiles de rol, sus modelos y permisos están en `.opencode/agents/`; el agente y provider predeterminados se configuran en `opencode.jsonc`.

Al instalar esta plantilla, el mantenedor del repositorio debe completar las secciones de propósito, arquitectura, comandos comprobados y límites del producto. No dejes marcadores o ejemplos ficticios como normas reales del proyecto.

## Trabajo con OpenCode

- En este proyecto el flujo predeterminado es `meytel-orchestrator` y los especialistas se llaman `meytel-repo-explorer`, `meytel-planner`, `meytel-implementer`, `meytel-reviewer`, `meytel-security` y `meytel-docs-writer`.
- Sigue las guías de protocolos del equipo que se hayan incorporado al repositorio. Si no están, conserva los principios operativos de los comandos: cambio conocido, incorporación primero de solo lectura y proyecto nuevo con decisiones previas al scaffold.
- Usa el agente integrado `build` o `plan` si el desarrollador lo selecciona expresamente; para aplicar este protocolo, usa el orquestador Meytel.
- Revisa las instrucciones más cercanas al archivo antes de modificarlo y mantén el diff dentro del alcance acordado.
- Un subagente no crea otros subagentes. Evita dos escritores para la misma zona del código.

## Descubrimiento de código y memoria

- Si `codebase-memory-mcp` está disponible, úsalo primero para descubrir código: empieza con `search_graph`, sigue relaciones con `trace_path` y consulta el fragmento concreto con `get_code_snippet`. Para relaciones más complejas usa `query_graph`; para una vista general, `get_architecture`.
- Usa `rg` para cadenas literales, mensajes de error, configuraciones y archivos no ejecutables. Si el grafo no conoce el repositorio, parece desactualizado o no cubre el lenguaje o archivo que necesitas, comprueba el índice y continúa con la fuente directamente.
- Contrasta las conclusiones relevantes en los archivos fuente antes de editar; el grafo ayuda a localizar evidencia, no sustituye la lectura del código.
- Conserva las fuentes de memoria e instrucciones que ya existan. No copies memoria personal a este repositorio.

## Verificación y entrega

- Ejecuta solo comprobaciones pertinentes y permitidas por el usuario y las instrucciones del repo. Distingue lo documentado, lo ejecutado y lo que no se pudo comprobar.
- En cambios sustanciales o de riesgo, pide una revisión independiente del diff candidato final. Si el diff cambia tras revisar, vuelve a revisar la nueva versión.
- Informa archivos, comportamiento, comandos/resultados, riesgos abiertos y decisiones pendientes. No afirmes éxito si no hay evidencia.
- El desarrollador conserva las decisiones de producto, integración y publicación. No hagas `git push`, merge ni despliegues por iniciativa propia.

## Compilación y frontend

- El binario `cmd/aegis-server` incrusta el frontend compilado mediante `//go:embed all:dist` (`web/admin/embed.go`). Si hay cambios en `web/` que afecten al build del admin, ejecuta `npm run build` en `web/admin` **antes** de `go build`; si no, el binario incluirá un `dist` obsoleto.
- Antes de compilar Go, comprueba que `web/admin/dist` es posterior a los fuentes web modificados (o revisa la salida de Vite). Si no hubo cambios web, el build de Go puede ejecutarse solo.
- Para compilar el servidor, sigue `cmd/AGENTS.md`: `go build` directo, por defecto `linux/amd64`, con `-buildvcs=false -trimpath -ldflags "-s -w"` y sin `make`.

## Documentación y changelog

- Todo cambio visible para el usuario (feature, cambio de comportamiento, fix relevante, config/API, seguridad) debe añadir entrada en `CHANGELOG.md` bajo `## [Unreleased]` con las categorías de Keep a Changelog (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`).
- Las features nuevas se documentan en `docs/` y se enlazan desde la entrada del changelog correspondiente.
- Las entradas van en inglés, concisas y orientadas al usuario; evita detalles internos salvo que tengan impacto operativo.
- Al preparar un release, mueve `[Unreleased]` a la versión con fecha y no reescribas versiones ya publicadas.
- No dupliques el changelog por submódulo (`web/`, `cmd/`); el changelog de la raíz es la única fuente.

## Datos y proveedor

- En proyectos Meytel usa el workspace corporativo OpenCode Zen conectado localmente.
- No escribas API keys, tokens, credenciales ni datos personales en este repositorio o en un prompt.
- Comprueba con el responsable la clasificación de datos y la política aplicable antes de enviar información sensible a un modelo.
