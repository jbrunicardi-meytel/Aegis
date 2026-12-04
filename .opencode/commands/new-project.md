---
description: Define el primer alcance y arquitectura antes de crear un proyecto
agent: meytel-orchestrator
subagent: false
---
Petición de proyecto nuevo: $ARGUMENTS

Antes de crear carpetas, scaffolding, código o dependencias:

1. Resume problema, usuarios, objetivo, límites y resultado mínimo esperado.
2. Identifica integraciones, datos, autenticación, operación y riesgos.
3. Expón decisiones de arquitectura que realmente condicionen la solución. Compara opciones solo cuando haya una elección real e incluye coste, riesgo, compatibilidad y reversibilidad.
4. Separa hechos, supuestos y preguntas abiertas. Si ayuda, usa `meytel-planner` para estructurar la propuesta.
5. Propón un primer recorrido vertical y cómo verificarlo.
6. Devuelve decisiones para el equipo y espera su confirmación antes de generar archivos o código.

Después de la aprobación explícita, implementa solo el alcance acordado, aplica las convenciones elegidas y reporta verificaciones y riesgos. El desarrollador conserva la decisión de arquitectura e integración.
