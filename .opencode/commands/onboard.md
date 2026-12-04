---
description: Reconoce un repositorio heredado sin cambiar archivos
agent: meytel-orchestrator
subagent: false
---
Petición de incorporación: $ARGUMENTS

Haz una primera pasada estrictamente de solo lectura. No edites archivos ni configures dependencias.

1. Lee AGENTS.md e instrucciones específicas. Si hay codebase-memory-mcp, empieza por sus herramientas de grafo para descubrir código.
2. Identifica stack y comandos documentados para instalar, arrancar, formatear, analizar y verificar.
3. Reúne evidencia de estructura, módulos, flujos, dependencias externas, integraciones, datos y límites de confianza.
4. Si falta una respuesta, delega preguntas acotadas a `meytel-repo-explorer`. Investiga en paralelo solo preguntas independientes que justifiquen el coste.
5. Distingue hechos documentados, comandos realmente ejecutados e hipótesis. Registra fallos preexistentes como línea base.
6. Entrega una tabla con hecho/duda, evidencia (ruta y sección o símbolo) y estado de verificación; añade preguntas que el equipo debe resolver antes de editar.

No conviertas una inferencia en convención del equipo. Espera a que el desarrollador revise el informe antes de proponer cambios a instrucciones, dependencias o arquitectura.
