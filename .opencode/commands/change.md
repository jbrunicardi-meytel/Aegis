---
description: Aplica el flujo proporcional de cambio conocido en Meytel
agent: meytel-orchestrator
subagent: false
---
Petición de cambio: $ARGUMENTS

Trabaja sobre el repositorio actual siguiendo sus instrucciones.

1. Resume objetivo, aceptación y restricciones. Pregunta solo si falta una decisión funcional o de riesgo que cambie materialmente la solución.
2. Lee el estado y el contexto necesarios. Si codebase-memory-mcp está configurado, utiliza primero su grafo para descubrir código.
3. Clasifica el riesgo. Cambios pequeños, claros y de bajo riesgo los puedes editar directamente. Si falta contexto, delega una pregunta acotada a `meytel-repo-explorer`; si hay decisiones o varios pasos, pide un plan breve a `meytel-planner`; delega cambios medianos o complejos a `meytel-implementer`.
4. Ejecuta solo las comprobaciones pertinentes permitidas por las instrucciones y el alcance. Informa qué comandos ejecutaste y qué resultado observaste.
5. Para cambios sustanciales o de riesgo medio/alto, pide a `meytel-reviewer` una revisión independiente del diff final. Si afecta autenticación, autorización, datos sensibles, entradas externas, dependencias o límites de confianza, incorpora `meytel-security`.
6. No asignes escrituras simultáneas sobre los mismos archivos. Si el diff cambia después de la revisión, vuelve a revisar la versión final.
7. Cierra con archivos y comportamiento modificados, verificaciones ejecutadas/no ejecutadas, hallazgos y riesgos pendientes. El desarrollador decide si integra el cambio.
