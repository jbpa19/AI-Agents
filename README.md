# AI-AGENTS

### Local-first Multi-Agent AI System

![Version](https://img.shields.io/badge/version-0.1.0--alpha-blue)
![Python](https://img.shields.io/badge/Python-3.14-blue)
[![Automated tests](https://github.com/jbpa19/AI-Agents/actions/workflows/tests.yml/badge.svg)](https://github.com/jbpa19/AI-Agents/actions/workflows/tests.yml)
![Status](https://img.shields.io/badge/status-active%20development-orange)
![Inference](https://img.shields.io/badge/inference-local-green)

**Author:** José Bernardo Peña Arcila

## English

### Overview

AI-AGENTS is a local-first multi-agent AI framework
under active development, designed to combine local
language models, deterministic computational tools,
specialized agents, independent validation mechanisms,
and controlled task orchestration.

The project explores practical approaches to AI
automation, data protection, technological independence,
and resource-efficient local inference.

Its initial application demonstrates project performance
analysis using Earned Value Management (EVM).

### Core capabilities

- Local LLM inference through Ollama.
- Provider-independent LLM interfaces.
- Specialized research and analysis agents.
- Deterministic EVM calculations.
- Independent response validation.
- Controlled multi-agent orchestration.
- Explicit web authorization from the CLI through the research agent to web tools.
- Local Markdown report generation.
- Automated regression and integration testing.

### Architecture

```mermaid
flowchart TD
    U[User / CLI] --> C[Coordinator]
    C --> A[Analyst]
    C --> R[Researcher]
    A --> E[Deterministic EVM Engine]
    A --> P[LLM Provider Interface]
    P --> O[Ollama]
    A --> V[Independent Validators]
    R --> W[Web Search and Reader]
    R --> L[Local LLM]
    A --> D[Documenter]
    R --> D
    D --> F[Local Reports]
```

### Technology stack

| Component | Technology |
|---|---|
| Programming language | Python |
| Operating system | Linux |
| Local inference | Ollama |
| Language model | Qwen3 1.7B |
| LLM integration | LangChain Ollama |
| Web search | DDGS |
| Web processing | Requests / BeautifulSoup |
| Testing | unittest |
| Version control | Git |
| Future orchestration | LangGraph |

### Installation

Prerequisites:

- Python 3.14
- Git
- Ollama installed and running

```bash
git clone https://github.com/jbpa19/AI-Agents.git
cd AI-Agents

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt

ollama pull qwen3:1.7b
```

### Usage

Local project analysis:

```bash
python main.py analysis \
    --pv 80000 \
    --ev 70000 \
    --ac 75000 \
    --bac 100000 \
    --save
```

Explicitly authorized web research:

```bash
python main.py research \
    --topic "Earned Value Management" \
    --allow-web \
    --save
```

Only use non-sensitive information in external
research queries.

Combined workflow:

```bash
python main.py combined \
    --pv 80000 \
    --ev 70000 \
    --ac 75000 \
    --bac 100000 \
    --topic "EVM performance improvement" \
    --allow-web \
    --save
```

### Automated testing

```bash
python -m unittest discover -s tests -v
```

Baseline: 108 automated tests passed locally on December 21, 2026.

Continuous integration: [GitHub Actions](https://github.com/jbpa19/AI-Agents/actions/workflows/tests.yml) runs the suite on Ubuntu with Python 3.14 on pushes and pull requests to `main`, and can also be triggered manually. The first run on December 27, 2026 [passed all 108 tests](https://github.com/jbpa19/AI-Agents/actions/runs/52134626208). The suite does not require an active Ollama service or a model download; it does not establish live inference or live web research performance.

Previous independently reproduced result (December 27, 2026): [131 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52135663533), including 23 new offline web-reader security regression tests. DNS and HTTP transports are mocked to test address filtering, connection pinning, TLS configuration, redirects, response validation, size limits, and error handling without external connections. These tests do not verify live TLS or provide a complete security guarantee.

The authorization change was validated on December 27, 2026: [147 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52137552299), including 16 additional tests for default denial, independent permissions, identity labels, and authorized context propagation.

The local audit change was validated on December 27, 2026: [166 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52138612938), including 19 new tests for audit metadata, correlation, privacy, private file permissions, unsafe-path rejection and fail-closed enforcement.

The temporary authorization change was validated on December 27, 2026: [186 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52139549779), including 20 new tests for lease expiry, revocation, copied contexts, task isolation, capacity, and audit failure.

The local identity attestation change was validated on December 27, 2026: [208 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52140506677), including 22 new tests for signed identity issuance, forgery and copy rejection, role verification, single claim, expiry, revocation, audit metadata and coordinator cleanup.

The process separation change was validated on December 27, 2026: [224 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52142333165), including 16 new tests for separate PID, equivalent results, resource limits, no_new_privs, minimal environment, malformed protocol, and fail-closed integration.

The seccomp change was validated on December 27, 2026: [241 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52150265402), including 17 new tests of actual syscall denials, valid EVM results and fail-closed filter initialization.

The authenticated IPC v2 change was validated on December 27, 2026: [261 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52151623462), including 20 new tests for message authentication, tampering, session and PID binding, wrong-key rejection and timeout cleanup.

### Linux process separation and syscall confinement

The analyst's deterministic EVM calculation now runs by default in a fresh Linux subprocess with a fixed JSON protocol and no model or web credentials passed to the child. The trusted broker invokes the fixed worker script with isolated Python imports, an explicit minimal environment, closed inherited file descriptors except a dedicated one-shot session-key pipe, a private temporary working directory and no shell. The worker uses kernel resource limits (2 CPU seconds, 128 MiB address space, 16 KiB file size, 32 open descriptors, no core dumps) and sets and verifies Linux `no_new_privs`. The broker imposes a 5-second execution timeout, validates the response schema, and denies the calculation on a failed, timed-out or invalid response without an in-process fallback. No new Python dependencies are required. Linux with seccomp filtering and the system library `libseccomp.so.2` is required for this worker (on Linux Lite/Ubuntu, install `libseccomp2` if missing: `sudo apt install libseccomp2`). The standalone deterministic function remains available for direct calculation tests.

**Kernel-enforced syscall confinement.** After trusted startup and loading the fixed calculator, and before reading the JSON request, the worker installs a native-architecture libseccomp filter with a default EPERM action. It permits only required memory/runtime calls, reading stdin, writing stdout/stderr, and closing those descriptors. Path-based filesystem operations, creating sockets (IPv4, IPv6 and Unix), process creation/execution and other unlisted syscalls are denied by the kernel. Filter setup failure aborts the task; there is no unconfined fallback. The broker closes unrelated inherited descriptors. The one-shot key pipe is closed before the filter is applied; no web or model credentials are passed.

**Authenticated inter-process communication (IPC v2).** Each EVM invocation has a fresh 256-bit HMAC-SHA-256 key and 128-bit random session identifier. The broker delivers the key only through a dedicated anonymous pipe inherited by the child, not via environment variables, command-line values, files or the JSON message. The trusted worker closes that pipe before seccomp activation and reads the request only after confinement. Request and response use distinct MAC domains and bind the protocol version, fixed EVM task, session, parent PID and data; the response also binds the request MAC and the child PID, which the broker checks against the actual subprocess handle. Duplicate JSON keys, invalid MACs, mismatched sessions/task/PIDs, replayed responses and unexpected schemas are rejected. A fresh key and child are used for every request; the five-second timeout kills and reaps the child. Session keys are not logged or stored by the application; MACs exist in the bounded IPC messages, including the temporary response file removed by the broker. No durable audit record contains them. This authenticates messages between the trusted broker and its spawned worker via possession of a session secret; it does not attest code integrity or defend against a compromised endpoint, malicious parent, or privileged/same-user process with access to memory or descriptors. It is separate from the existing researcher web authorization registry.

This is a narrow confinement boundary for the calculation phase, not a comprehensive sandbox: startup and trusted module loading occur before the filter, the process retains the caller's user, and the kernel, installed interpreter/library and repository must be trusted. It does not protect against a malicious parent or other same-user processes. The qualitative analyst, research network/model orchestration and documenter still run in the coordinator process, and existing web identities/leases remain process-local. Separate OS identities, confinement of other agents and cross-process authorization remain future work. CLI syntax is unchanged; failure of the worker returns an analysis error rather than silently running locally in the caller.

The research source-selection change was validated on December 27, 2026: [285 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52152882014), including 24 new tests of real confined selection, bounded inputs, authenticated grant/identity/PID correlation, revocation, and parent-mediated reads.

### Mediated research source selection

The first independent research capability is the deterministic source selector. The trusted parent performs the explicitly authorized search and normalizes at most five search results (title 256 characters, URL 2048 characters without truncation, description 1024 characters). A fresh child uses the existing Linux resource limits and seccomp allowlist, authenticates bounded IPC using a separate research protocol domain, and returns only ordered candidate indices. It receives the public grant/agent instance identifiers for correlation, not the actual authorization credential or model credentials. The broker verifies session, task, grant, agent instance, request MAC, real child PID, strict indices and the original snapshot; a child cannot introduce a new URL. The parent rechecks the live READ lease before and after selection, then reads at most three selected URLs through the existing DNS/HTTP checks; any worker or authentication failure prevents page reads and inference. No unconfined fallback. The local LLM and network transport remain in the trusted parent. This is an incremental research capability boundary, not full researcher isolation or independent workload identity. A compromised parent or trusted startup remains out of scope.

The evidence review change was validated on December 27, 2026: [310 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52153812607), including 25 new tests of authenticated review, heuristic quarantine, structured prompts, rejected model calls and fail-closed behavior.

### Confined evidence review and prompt-injection mitigation

Before invoking the local research model, the trusted parent snapshots up to three bounded evidence records (title 256 characters, URL up to 2048 without truncation, content 4000; explicit page-read flag). A fresh Linux worker uses authenticated IPC with a separate domain, existing seccomp/resource limits and fixed classification decisions. It applies conservative English/Spanish instruction-pattern heuristics, Unicode normalization and control-character checks across title, URL and text. Suspicious sources are quarantined in their entirety; only the original accepted snapshot records enter the model or report. The parent verifies decision count, schema, request MAC, session, grant/agent identifiers and actual child PID, rechecks the live READ lease, and fails closed if review fails. If all sources are quarantined there is no model call. Failed page reads use search descriptions, not transport exception details. Trusted model instructions are a separate system message; the user message contains structured JSON data explicitly labeled untrusted. No model tools are bound and non-text/empty/oversized or tool-call responses are rejected. The report identifies accepted evidence and quarantine count. This reduces exposure and impact, not a guarantee against prompt injection: heuristics have false positives/negatives, source content can still influence the model and accepted evidence is not verified for factual truth. HTML parsing, network transport and model inference still occur in the trusted parent.

The traceability validation change was validated on December 27, 2026: [338 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52155711195), including 28 new tests for exact citations, invented references, authenticated decisions, revocation and fail-closed behavior.

The evidence-only fallback was validated on December 28, 2026: [348 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52389460951), including 10 new integration regression tests for model failures, invalid responses and authorization at report release.

The numeric review change was validated on December 28, 2026: [368 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52390816634), including 18 new unit tests and two integration tests for bounded comparison and evidence-only fallback.

The provenance diagnostic was validated on December 28, 2026: [388 automated tests passed](https://github.com/jbpa19/AI-Agents/actions/runs/52392035801), including 17 new unit tests and three integration tests for documentary coverage, repeated excerpts, quarantine and model failure.

### Observable source provenance and documentary quality

The researcher produces a deterministic diagnostic from the final reviewed evidence snapshot, independently of the local model. It distinguishes successfully read page excerpts from search descriptions, reports URL scheme, observed excerpt length and possible extraction clipping, counts distinct normalized hosts of read pages with text, and flags repeated hosts or whitespace-normalized identical excerpts among those pages. It does not send additional network requests, infer publisher identity from domains, infer document completeness, or assign a trust score. Different hosts do not prove editorial independence; matching excerpts do not establish identical full documents; HTTPS does not certify factual accuracy. Authorship, publication date, editorial review, full-document integrity and factual reliability remain unassessed. The diagnostic is available even when the model fails, subject to the existing release authorization.

### Limited numeric discrepancy review

A separate deterministic review in the parent process checks explicit dimensionless CPI/SPI assignments in up to three previously reviewed, successfully read source excerpts. It compares only distinct URLs, excludes ambiguous within-source values, unsupported number formats and potentially truncated terminal values, and reports different values as candidate discrepancies, not confirmed contradictions. Equal values or no comparable evidence do not prove correctness. Projects, time periods, context and source independence are not established; no source reliability score is inferred. This diagnostic runs even if the model fails or abstains and does not use model-generated claims. The existing authorization gate still applies before report release.

### Independent traceability validation

The research model now receives parent-assigned source IDs and is requested to emit a bounded JSON report (at most six claims). Each claim must specify a source ID, exact literal excerpt (8–500 characters), and kind: quote, interpretation, or hypothesis. A fresh authenticated, seccomp-confined worker independently checks JSON schema, duplicate keys and claims, source membership, exact substring membership, length and forbidden controls; a quote must equal the excerpt, not a paraphrase. The response is bound to the actual worker PID, task, session, grant, agent instance and request MAC. The parent renders only accepted reports using its source metadata and clearly labels unread search descriptions, interpretations and hypotheses. Invalid or unavailable validation discards all model-generated text and preserves only the previously reviewed evidence. Insufficient information is a valid explicit empty result. The READ lease is rechecked before and after validation. This establishes literal traceability, not correctness, entailment, contradiction detection or source reliability; interpretations may still be wrong despite a real excerpt. No real Ollama or live web performance is established by mocked tests.

If the local model raises an error, returns malformed, empty, oversized or tool-call output, or the trace verifier is unavailable, the researcher returns reviewed external evidence only, with a fixed diagnostic and no exception details or generated text. The READ authorization is rechecked immediately before the model call and before releasing either the normal or degraded report; revocation, expiry or audit failure denies release.

### Hardware demonstration

The integrated local analysis workflow was tested
on December 21, 2026, using:

- Sony VAIO laptop.
- Intel Core i3-2310M processor.
- Approximately 11.6 GB RAM.
- Linux Lite 8.0.
- Python 3.14.4.
- Qwen3 1.7B running on CPU.

Observed results:

| Metric | Result |
|---|---:|
| End-to-end execution | 55.821 seconds |
| LLM total time | 53.917 seconds |
| Prompt tokens | 193 |
| Generated tokens | 82 |
| Generation speed | 3.59 tokens/s |
| Model size reported by Ollama | 1.9 GB |
| Automated tests passed | 108 |

These measurements represent one observed execution,
not a controlled comparative benchmark.

### Security approach

The project follows a local-first design philosophy.

Current controls include:

- Explicit web authorization through the CLI and coordinator, propagated to the research agent and enforced by the search tool, reader and DNS validation helper before external operations.
- Immutable authorization context with a process-local, HMAC-attested researcher instance identity and distinct search/read scopes. Missing, invalid, insufficient, unissued, expired or revoked contexts are denied. Only trusted orchestration code should issue identities and contexts.
- Deterministic validation of selected LLM output constraints.
- Web reader restrictions on local and private destinations, with offline regression tests covering DNS results and connection policy.
- Local report storage.
- Exclusion of operational data and backups from Git.
- Preservation of objective analysis when LLM inference fails.

These controls are preliminary. They do not constitute
a complete security boundary or production-grade
security certification.

The normal invocation remains `python main.py research --topic "Example" --allow-web`. Direct Python calls to `research`, `search_web`, `read_webpage` and `is_safe_url` now require a valid explicit authorization context appropriate to the operation. Use the main CLI rather than running the individual modules as scripts. The policy does not prevent arbitrary Python code in the same process from creating a context or accessing the network by other means.

### Temporary web authorization

Each normal coordinator research task receives a fresh in-memory lease with a 300-second (5-minute) default validity, measured using a monotonic clock. Trusted callers may select an integer duration from 1 to 900 seconds and a nonempty subset of search/read permissions. A lease must be registered and the exact issued context used; reconstructed values, expired and revoked grants are rejected. The active registry has a capacity of 256 leases, discards expired entries during issuance, is not persisted, and is reset in forked Linux child processes. The coordinator revokes its grant in a `finally` block on completion or failure. Direct trusted callers must first issue a researcher credential using `issue_agent_identity(AgentIdentity.RESEARCHER)`, supply it as `identity=` to `grant_research_web(True, ...)`, and revoke the grant and retire the identity when finished.

**Verifiable local identity.** The trusted coordinator issues a fresh UUID per research task, binds the role and instance ID with HMAC-SHA-256 using a random 256-bit process-local key, and verifies both the signature and exact registered credential. Each credential can be claimed for only one grant, expires within 900 seconds of issuance, and is retired at task completion or failure. The identity registry is bounded to 256 entries and expired entries are discarded during issuance; the key and registry reset in forked children. No keys or signatures are persisted. This is an attestation inside a trusted process, not authentication of independent workloads or protection against arbitrary Python with access to the issuer.

The reader rechecks the lease after DNS resolution and before HTTP transport. Revocation blocks new checks, not network operations already authorized or in flight, and cannot constrain arbitrary Python code in the same process. CLI usage remains unchanged; the approval is still explicit via `--allow-web`. Audit failure blocks issuance and permission checks; revocation removes the lease before writing its audit decision, including when the log is unavailable.

### Local authorization audit

The Linux prototype writes policy decisions to `logs/security_audit.jsonl` (excluded from Git). Records include UTC time, a per-grant UUID for correlation, declared agent role, whether identity verification succeeded where checked, verified instance UUID when available, requested permission, check stage, decision and fixed reason code. Successful grants include the requested TTL, and revocations and expired/inactive grant denials are recorded when checked. The CLI and coordinator record rejected web approvals, while the research entry point, search tool and DNS/reader layer record permission checks. The audit records authorization, not proof that a network operation subsequently succeeded.

The local regular file is created with user-only read/write permissions (0600); unsafe files/directories and symlinks are rejected. The implementation appends structured JSON lines and synchronizes each record before allowing a web operation. If the record cannot be stored, web access is denied. Queries, URLs, credentials, reports, model responses and exception details are not logged. This is a cooperative, local file-based audit, not an encrypted, tamper-evident or system-wide log. Automatic rotation, retention policies, and externally enforced identity remain future work. Inspect the log locally; do not commit or share it.

### Current limitations

- Deterministic rather than autonomous orchestration.
- LangGraph is pinned in `requirements.txt`, but active orchestration uses explicit Python coordinator methods; operational LangGraph integration remains planned.
- Research agent provider abstraction remains pending.
- Semantic validation is incomplete.
- Output length and formatting are not fully enforced.
- Direct calls to the supported research agent and web tools are denied without explicit authorization; in-process code is still trusted and can construct contexts or use other network libraries.
- Advanced identity, authorization, and isolation controls
  remain under development.
- Installation on independent hardware is not yet verified.
- Integrated live research and combined workflows require
  additional end-to-end verification.

### Roadmap

- Generalized agent and tool interfaces.
- Structured task and response contracts.
- LangGraph orchestration.
- Semantic and contextual validation.
- Independent workload authentication, scoped delegation and revocation enforced outside the Python process.
- Controlled tool execution.
- Tamper-evident audit storage, retention controls and external security policy enforcement.
- Educational and enterprise applications.

---

## Español

### Descripción

AI-AGENTS es un sistema multiagente de inteligencia
artificial orientado al procesamiento local.

Su arquitectura combina modelos de lenguaje,
herramientas computacionales deterministas, agentes
especializados, validadores independientes y mecanismos
controlados de coordinación.

El proyecto investiga alternativas para la automatización
inteligente, la protección de datos, la independencia
tecnológica y el aprovechamiento de recursos
computacionales limitados.

Su primera aplicación funcional está orientada al análisis
del desempeño de proyectos mediante la metodología
Earned Value Management (EVM).

### Capacidades actuales

- Inferencia local mediante Ollama.
- Interfaces independientes de proveedores LLM.
- Agentes especializados en investigación y análisis.
- Cálculos deterministas de indicadores EVM.
- Validación independiente de respuestas.
- Coordinación controlada de tareas.
- Autorización explícita para investigación web desde la CLI hasta el agente investigador y las herramientas de búsqueda, lectura y resolución DNS. El contexto de permisos es inmutable, utiliza una etiqueta de identidad y separa búsqueda de lectura; no equivale a autenticación ni aislamiento del proceso.
- Generación local de informes Markdown.
- 108 pruebas originales superadas localmente y reproducidas en GitHub Actions; el conjunto ampliado de [131 pruebas automatizadas superadas](https://github.com/jbpa19/AI-Agents/actions/runs/52135663533) incluye 23 pruebas nuevas del lector web con DNS y transporte HTTP simulados (27 de diciembre de 2026, Ubuntu y Python 3.14). No se realizaron conexiones reales en esas pruebas ni se certifica la seguridad integral del sistema.
- El cambio de autorización superó [147 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52137552299), incluidas 16 nuevas pruebas de permisos y propagación del contexto.
- El registro de auditoría superó [166 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52138612938), incluidas 19 nuevas pruebas de privacidad, correlación, permisos del archivo y denegación ante fallos del registro.
- La separación de procesos superó [224 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52142333165), incluidas 16 nuevas pruebas del trabajador EVM.
- La recuperación de evidencia superó [348 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52389460951), incluidas 10 nuevas pruebas ante fallos del modelo y verificación de permisos al entregar el informe.
- La revisión numérica superó [368 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52390816634), incluidas 20 nuevas pruebas unitarias y de integración.
- La revisión de procedencia superó [388 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52392035801), incluidas 20 nuevas pruebas unitarias y de integración.
- Calidad documental y procedencia: distingue extractos de páginas leídas de descripciones del buscador, observa esquema URL, longitud y posible recorte, cuenta hosts distintos y señala coincidencias de host o extracto normalizado. No realiza conexiones adicionales, no asigna puntuación de confianza ni infiere autoría, fecha, independencia, revisión editorial o veracidad; funciona incluso sin el modelo, sujeto a autorización.
- Revisión numérica limitada: compara asignaciones explícitas CPI/SPI de páginas leídas y revisadas, excluye valores ambiguos y formatos no admitidos y señala diferencias candidatas sin afirmar contradicción, independencia, identidad de proyecto o período ni veracidad. Funciona aunque falle el modelo y respeta la autorización de entrega.
- Recuperación segura ante fallos del modelo: se conserva exclusivamente la evidencia externa revisada ante fallos de Ollama, respuestas inválidas o indisponibilidad del verificador; no se divulgan excepciones ni salidas rechazadas. Se comprueba el permiso READ antes del modelo y antes de entregar el informe, incluso en modo degradado.
- La validación de trazabilidad superó [338 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52155711195), incluidas 28 nuevas pruebas de citas, autenticación, revocación y denegación segura.
- Validación independiente de trazabilidad: el modelo propone JSON con fuente identificada, extracto textual exacto y categoría (cita, interpretación o hipótesis). Un trabajador confinado autentica y verifica estructura, coincidencia literal y vinculación de fuente; si falla, descarta el texto generado y conserva la evidencia previamente revisada. Se distingue una descripción del buscador de una página leída. No certifica veracidad, inferencia semántica ni contradicciones; interpretaciones e hipótesis se etiquetan no verificadas.
- La revisión de evidencias superó [310 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52153812607), incluidas 25 nuevas pruebas de cuarentena, autenticación, separación de mensajes y denegación segura.
- Revisión confinada de evidencias externas: patrones heurísticos en español/inglés, normalización Unicode y caracteres de control; cuarentena de fuente completa, decisiones IPC autenticadas, separación de mensaje system y datos JSON no confiables y rechazo de respuestas no textuales o con llamadas a herramientas. No se invoca el modelo si todas las fuentes están en cuarentena. Mitigación parcial, no garantía contra prompt injection ni verificación factual. El parseo HTML, transporte y modelo siguen en el padre.
- La selección de fuentes confinada superó [285 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52152882014), incluidas 24 nuevas pruebas de selección, autenticación, revocación e intermediación.
- Selección de fuentes de investigación en un proceso independiente confinado: el coordinador conserva el acceso web y la credencial, envía una lista acotada de hasta cinco resultados, autentica la respuesta con sesión, identificadores de autorización/instancia y PID, y acepta únicamente índices de la lista original. Comprueba la vigencia del permiso antes y después; lee como máximo tres páginas con las comprobaciones existentes. No hay ejecución alternativa sin confinamiento. El transporte web, el LLM y la composición del informe permanecen en el proceso de confianza; no equivale aún al aislamiento integral del investigador.
- El IPC autenticado v2 superó [261 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52151623462), incluidas 20 nuevas pruebas de autenticación, alteración, sesión y PID.
- IPC autenticado v2 para el trabajador EVM: una clave HMAC-SHA-256 de 256 bits y sesión aleatoria de 128 bits por invocación. La clave se entrega por tubería anónima dedicada, cerrada antes de seccomp; las solicitudes y respuestas autentican tarea, sesión, datos y PID, y la respuesta vincula el MAC de la solicitud y el PID real del hijo. Se rechazan alteraciones, reutilización entre sesiones, esquemas erróneos y claves o identidades incorrectas. Sin registro ni almacenamiento persistente de claves; los MAC forman parte de los mensajes, incluido el archivo temporal de respuesta que elimina el coordinador. No equivale a autenticación de código independiente ni protege contra extremos comprometidos; las identidades web siguen siendo independientes.
- El confinamiento seccomp superó [241 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52150265402), incluidas 17 nuevas pruebas de denegación real de llamadas al sistema, cálculo válido y fallo seguro de inicialización.
- Primera separación de procesos en Linux: el cálculo determinista EVM usa un trabajador exclusivo, protocolo JSON acotado, entorno mínimo, límites de recursos, `no_new_privs` y tiempo máximo de ejecución. No transmite credenciales web ni del modelo al hijo ni retorna al cálculo dentro del coordinador si falla. El trabajador instala seccomp mediante libseccomp antes de leer la entrada; el kernel deniega las llamadas no autorizadas, incluidas las operaciones por ruta en archivos, sockets y creación/ejecución de procesos. Si no se activa el filtro, la tarea falla sin alternativa desprotegida. Requiere Linux con seccomp y la biblioteca de sistema `libseccomp2` (`sudo apt install libseccomp2` si falta). El arranque y la carga del código confiable preceden al filtro; conserva el usuario del padre, y el LLM y los otros agentes siguen en el proceso principal. No equivale a un sandbox integral.
- La identidad verificable local superó [208 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52140506677), incluidas 22 nuevas pruebas de identidad, suplantación, reutilización y revocación.
- La identidad verificable local vincula el rol y UUID de cada investigador con HMAC-SHA-256 y una clave efímera en memoria. Cada identidad solo puede usarse para una autorización, vence en un máximo de 900 segundos y se retira al finalizar. No equivale a identidad independiente ni aislamiento del sistema operativo.
- Las autorizaciones temporales superaron [186 pruebas automatizadas](https://github.com/jbpa19/AI-Agents/actions/runs/52139549779), incluidas 20 nuevas pruebas de vencimiento, revocación, aislamiento entre tareas y fallos de auditoría.
- Autorizaciones temporales y revocables por tarea: 300 segundos por defecto (cinco minutos), máximo 900 segundos para llamadores confiables, alcance de búsqueda/lectura, registro en memoria y revocación automática al finalizar o fallar la tarea del coordinador. Los contextos reconstruidos, vencidos o revocados se rechazan. El lector comprueba el permiso nuevamente después de DNS y antes de abrir el transporte HTTP. No se cancelan operaciones ya iniciadas ni se impide que código Python arbitrario utilice otros recursos.
- Registro local de decisiones de autorización en `logs/security_audit.jsonl`, excluido de Git. Guarda hora UTC, identificador de correlación, identidad declarada, permiso, etapa, decisión y motivo fijo; no guarda consultas, URL, credenciales, informes ni respuestas del modelo. Si no se puede registrar una decisión, se deniega el acceso web. El archivo local tiene permisos 0600 y no equivale a un registro cifrado, inmutable o de todo el sistema; rotación y retención quedan pendientes.

### Estado del proyecto

Versión de desarrollo: 0.1.0-alpha.

La arquitectura continúa evolucionando hacia un sistema
generalizable, extensible y tecnológicamente independiente.

LangGraph figura como dependencia en `requirements.txt`, pero la coordinación activa utiliza métodos explícitos de Python. Su integración operativa, la validación semántica, la identidad autenticada de agentes y los mecanismos de autorización, revocación y aislamiento fuera del proceso forman parte del desarrollo posterior. Las llamadas directas a las herramientas web requieren un contexto de autorización explícito; se conserva la interfaz principal existente con `--allow-web`. El código Python arbitrario dentro del proceso aún puede emitir contextos o utilizar otras bibliotecas de red.

Los controles actuales no representan una garantía
integral de seguridad ni una certificación para
entornos de producción.

### Autor

José Bernardo Peña Arcila

Research, Network Engineering, Local AI Systems,
Multi-Agent Architectures and Educational Technologies.

GitHub: https://github.com/jbpa19
