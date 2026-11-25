---
name: decompose
description: Architecturally decompose unknown ("black-box") software to understand its inner workings, identify its components, and component relationships. Decompose, then produce OWASP Threat Dragon compatible a Data Flow Diagram (DFD) and identify trust boundaries to support threat modeling and further security analysis
metadata:
  author: Juho Salomäki
  version: "0.2.0"
---

## When to Use
- Before threat modelling, when Data Flow Diagram (DFD) and trust boundaries are not available
- Major refactor or upgrade
- Before security architecture review
- Attack surface is extended (internet-facing components)
- New third-party system or an API is integrated
## When NOT to use
- Minor change to the software that does not affect the architecture or data flow
- Minimum Viable Product (MVP) or prototype software that is not intended for production use is under development
- Introducing a commercial software with no customizations or integrations (off-the-shelf software)
- Only static content

## Data Flow Diagram (DFD) and Trust boundaries
Collect architectural information. Create `decomposition-results.json` file in `artefacts/` folder and fill it with `OWASP Threat Dragon` schema formatted DFD + trust boundaries. **Use** the `v2.x schema` (**use** `schema.json` as reference).

### Step 1. Collect initial information
Start by understanding the system architecture and load it to context

1. Look for API specifications (e.g., OpenAPI/Swagger) and collect:
   - endpoints: (e.g., `/api/v1/profile`)
   - HTTP methods: (e.g., `GET`, `PUT`)
   - auth scopes: (e.g., `Bearer`)
   - request/response payloads
   - additional extensions (e.g., `x-amazon-apigateway-integration`)

2. Look though Infrastructure-as-Code (e.g., Terraform, Ansible):
    - Docker/Docker Compose files
    - CI/CD pipelines (e.g., `deploy.yml`)
    - Resources (e.g., Provider-specific Datastores, Compute, Integrations, APIs)
    - Firewall Configurations / Security Groups (e.g., ingess from service port/subnet)
    - Networking (e.g., subnetting structure)

3. Parse source-code and look for:
    - imports (e.g., HTTP libraries)
    - file types (e.g., `.ts` instead of `.js` indicates TypeScript)
    - dependencies (e.g., external integrations)
    - ORM schemas and DTO models
    - security configurations
    - database drivers
    - file system writes or cloud resource calls
    - Look for gRPC, REST, WebSocket, or other network calls
    - Web controllers (e.g., Express.js/Nest.js/Next.js routes, Spring MVC controllers)
    - Application configuration files or manifests (always ask permission to view)

4. If `SPEC.md` exists, try to understand what changes user is trying to implement and how it will change the architecture

### Step 2. Create Initial OWASP Threat Dragon Catalogue
Draft OWASP Threat Dragon formatted json file based on the `v2.x schema` (**use** `schema.json` as reference).

Top-level document structure required by `schema.json`:
- `version`: Threat Dragon version string (e.g., `"2.3.0"`)
- `summary`: Project metadata containing `title` (required), `owner`, `description`, `id` (integer or UUID)
- `detail`: Model definition containing:
  - `contributors`: Array of contributor objects (e.g., `[{ "name": "..." }]`)
  - `diagrams`: Array of diagram objects (**must be plural** `detail.diagrams`, never singular `detail.diagram`). Each diagram object **must include** the following:
    - `title`: Diagram title string
    - `description`: Diagram overview string
    - `diagramType`: `"STRIDE"` (or other supported methodology)
    - `id`: Integer sequence index (e.g. `0`)
    - `version`: Version string (e.g. `"2.3.0"`)
    - `thumbnail`: `"./public/content/images/thumbnail.stride.jpg"` (**Required by `schema.json`**; omission causes validation failure!)
    - `cells`: Array of diagram cells
  - `diagramTop`: Sequence counter for diagrams (e.g., `1`)
  - `reviewer`: Reviewer string (e.g., `"Security Architect"`)
  - `threatTop`: Highest threat number counter (initialize to `0` since threats are empty during decomposition)

Instructions to follow for diagram cells: 
  - Populate summary and detail sections
  - Fill Actors, Processes, Stores, Flows, and Trust Boundaries (curves and boxes) based on technical findings
  - If `SPEC.md` exists, fill Actors, Processes, Stores, Flows, and Boundaries based on what user is trying to implement
  - **Initialize cell data**:
    - Every cell must set `data.hasOpenThreats: false` (required by `schema.json`)
    - Every cell must set `data.type` to its corresponding `tm.*` type (required by `schema.json`)
    - Initialize `data.threats: []` empty array inside `data` (never at cell root)

### Step 3. Visualize OWASP Threat DFD
Shapes must be structured for immediate clarity, visual hierarchy, and zero clutter for human reviewers and auditors.

#### 1. Universal trust zone based layout (from left to right)
Architecture universally decomposes into different **trust zones**, regardless of whether the system is a web app, browser extension, cloud service, or distributed network. Trust zone can be anything from and DMZ, public internet, application tier, among other things. Trust zones meet at trust boundaries. Always lay out components in logical horizontal tiers:

- **Zone 1: Client / ingress Tier (left, e.g., $x: 30 - 260$)**:
  - Typically human end-users / external client machines (`tm.Actor`).
  - Typically ingress adapters, client-side scripts, or untrusted DOM contexts (`tm.Process`).
  - *Human Actor Rule*: Human users operating client hardware/browsers MUST sit **outside** untrusted execution perimeters.
  - **Note that** not all external dependencies are equal
- **Zone 2: Privileged application core / sandbox (center, e.g., $x: 290 - 830$)**:
  - Primary compute processes (service workers, backend APIs, microservices, daemons).
  - *Local Stores Rule*: **Internal stores (in-memory caches, local sync storage) MUST sit vertically above or below their owning process** ($y: 50 - 70$). NEVER force internal stores to the far right—that creates chaotic cross-diagram spaghetti lines.
  - **Note that** not all internal stores should be coupled; Split by sensitivity and blast radius (e.g., control/admin plane, sensitive data stores). A bug in a microservice should not compromise unrelated stores.
- **Zone 3: External services & remote datastores (right, e.g., $x: 870 - 1200$)**:
  - External third-party APIs, remote web servers, external identity providers (`tm.Actor`).
  - Remote persistent databases, cloud object storage (`tm.Store`).
  - **Note that** not all external dependencies are equal; Subdivide them by direction and trust (e.g., inbound vs outbound, trusted vs untrusted).
- **Other**
  - Even inside a network zone / VPC, treat tenant boundaries, machine-to-machine identities and privilege escalations as distinct trust boundaries.

#### 2. Perimeter enclosure with `trust-boundary-box`
- Encapsulate each functional trust domain in a `trust-boundary-box` (`tm.BoundaryBox`).
- Visual styling for boundary boxes:
  - Every trust zone/boundary: untrusted / external boundaries / internal core / sandbox etc: `attrs.body.stroke: "#e74c3c"` (red), `strokeWidth: 2`, `strokeDasharray: "6 4"`.
  - Leave `fill: "transparent"` so underlying grid and nodes remain visible.

#### 3. AntV X6 edge routing & connector rules
OWASP Threat Dragon v2 uses AntV X6 engine for edge rendering. Follow these strict routing rules:
- **Multi-waypoint & bus flows**: When an edge has 2 or more waypoints (`vertices`) to route around components or along the canvas baseline, **ALWAYS use `connector: "rounded"` or `connector: "normal"`**.
  - **CRITICAL**: **Never use `connector: "smooth"` on edges with 2+ vertices**. X6's cubic spline interpolation will overshoot collinear and distant coordinates, creating massive 360 degree balloon loops.
- **Short direct links**: `connector: "rounded"` or `connector: "smooth"` is acceptable ONLY when there are zero waypoints and nodes are adjacent.
- **Clean orthogonal busses**: For cross zone return flows (e.g., target web server delivering assets to client DOM), route cleanly along the canvas floor (e.g., $y: 535$) with orthogonal vertices:
  `vertices: [{ x: sourceBottomX, y: busY }, { x: targetBottomX, y: busY }]`.

#### 4. Zero-collision labeling heuristics
Threat Dragon places edge labels at the **exact midpoint (`distance: 0.5`)** of the edge path:
- **No bidirectional parallel midpoints**: If Node A communicates with Node B and Node B communicates back with Node A, NEVER let both edges take the same straight line path.
  - Route one flow curving outward to the left/top using a vertex (e.g. `vertices: [{ x: 380, y: 380 }]`).
  - Route the return flow curving outward to the right/bottom (e.g. `vertices: [{ x: 730, y: 380 }]`).
  - This ensures their midpoints are separated by at least 150–200 px, preventing label smashing.
- **Compact edge labels (max 2–4 Words)**: Never place long sentences or descriptions on the canvas edge label. Use concise identifiers (`"Scan Request"`, `"HTTPS DB Lookup"`, `"CT & WHOIS"`, `"Sync Config"`). Full technical details belong in `data.description`.
- **Highlight boundary-crossing flows**: Color lines that cross a trust boundary with `attrs.line.stroke: "#e74c3c"` (red) and `strokeWidth: 2` to highlight the attack surface visually. Internal trusted intra-zone flows should use `stroke: "#2c3e50"` and `strokeWidth: 1.5`.
- **Vertical store alignment**: Position stores directly above or below their primary interacting process so store access flows travel vertically straight up or down ($x_1 = x_2$), avoiding diagonal intersections across process channels.

### Quick reference
| DFD Element name | Shape (`shape`) | Data Type (`data.type`) | Explanation | Examples |
|---|---|---|---|---|
| Actors | `actor` | `tm.Actor` | Externally accessing entity | Human (e.g., Admin, User) or Machine (e.g., Webhooks, Third-party APIs) |
| Processes | `process` | `tm.Process` | Compute resource | Microservices, Serverless functions (e.g., AWS Lambda), Cron workers, Edge routers, REST-APIs |
| Data Store | `store` | `tm.Store` | Data persistence | Databases (e.g., PostgreSQL), Caches (e.g., Redis), Object Storage (e.g., AWS S3 Buckets), File systems, Elasticsearch |
| Data Flow | `flow` | `tm.Flow` | Network communications | HTTP/gRPC calls, Message queues (e.g., Kafka, RabbitMQ), WebSocket channel, Database connections |
| Trust boundary curve | `trust-boundary-curve` | `tm.Boundary` | Perimeter transitions (curve edge) | Unauthenticated to authenticated, Public subnet to private subnet, internet to DMZ |
| Trust boundary box | `trust-boundary-box` | `tm.BoundaryBox` | Perimeter enclosures (rectangular container) | VPC boundary box, Kubernetes cluster namespace, isolated container network enclosure |
| Text block | `td-text-block` | `tm.Text` | Diagram annotations & title block | System description notes, legend, or diagram header text |

### Rendering compatibility that is not covered in `schema.json`

`schema.json` only validates structure/types, not the values Threat Dragon's UI actually needs to render the diagram. Knowledge gathered against the Threat Dragon `td.vue` source (`service/x6/shapes/*`, `service/entity/default-properties.js`):

- `diagram.diagramType` must be one of the threat-modeling methodologies Threat Dragon recognizes: `STRIDE`, `CIA`, `LINDDUN`, `PLOT4ai`, or `Generic`. Do **not** use a format name like `"DFD"` - the summary/description still loads, but the diagram canvas silently fails to render.
- Registered `shape` values are exactly: `actor`, `process`, `store`, `flow`, `trust-boundary-curve`, `trust-boundary-box`, `td-text-block`.
- `data.type` values are exactly: `tm.Actor`, `tm.Process`, `tm.Store`, `tm.Flow`, `tm.Boundary` (curve), `tm.BoundaryBox`, `tm.Text`.
- **Visible labels are NOT driven by `data.name`.** Each cell needs its own separate label field or it renders with a generic/localized shape name (e.g. Finnish UI shows "Toimija"/"Prosessi"/"Tietovirta"/"Säilö"):
  - Node shapes (`actor`, `process`, `store`) need a top-level `"label": "<name>"` string property (sibling of `shape`/`position`/`size`).
  - Edge shapes (`flow`, `trust-boundary-curve`) need a top-level `"labels": ["<name>"]` array of plain strings (sibling of `shape`/`source`/`target`).
  - Keep `data.name` populated too (used for reports/properties panel), but it does not by itself paint the on-canvas text.
- `store` shapes render as parallel lines, not a stroked box: give them `attrs.topLine`/`attrs.bottomLine` (stroke/strokeWidth), and leave `attrs.body` transparent/unstroked (don't just reuse the `actor`/`process` `attrs.body` stroke pattern).
- `trust-boundary-curve` is an edge (not a box): its `source`/`target` can be plain `{x, y}` canvas coordinates (not `{cell: id}`), `connector: "smooth"`, and `attrs.line` typically uses `strokeWidth: 3`, `strokeDasharray: "10 5"`, `sourceMarker`/`targetMarker: null` (dashed, no arrowheads).
- `threats` **must** be nested inside `data.threats` and **never** as a sibling of `data` at the cell root. `schema.json` lists `threats` as a cell-level property alongside `attrs`/`data`/`id`/`position`/`size`, but `td.vue`'s own defaults (`service/entity/default-properties.js`, e.g. `actor.data.threats = []`) and every read/write path (`service/threats/index.js`'s `hasOpenThreats`/`filter`/`filterForDiagram`, `GraphMeta.vue`) only ever look at `cell.data.threats`. A cell-level sibling `threats` array validates fine against `schema.json` but is silently ignored by the app: imported diagrams show zero threats with no error. Before writing `decomposition-results.json`/`threat-model-results.json`, grep the file for `^\s*"threats":` at the cell-root indentation (i.e. **NOT** indented one level deeper inside `data`) and confirm there are zero matches.

## Common Rationalizations
| Rationalization | Reality |
|---|---|
| "I already looked through IaC, no need to search for cloud calls in source-code" | The setup may be more complex than initially seemed |
| "I will switch to Open Threat Model format, so output is less coupled" | OWASP Threat Dragon specific schema is chosen intentionally, use it strictly |
| "I am unsure about this part of the diagram schema" | If you are uncertain, seek clarification from the official threat dragon repository or documentation before making assumptions. In any other case, always ask the user for guidance |

## Red Flags
- Empty catalogue
- All shapes placed at the same coordinates (e.g., 0,0)
- Text overlaps in diagram canvas
- Threat lists are not empty

## Verification
After completing the decomposition confirm that:
- [ ] `decomposition-results.json` exists in `artefacts/` folder
- [ ] `decomposition-results.json` is populated and uses `OWASP Threat Dragon v2.x` schema (**use** `schema.json` as reference)
- [ ] `detail.diagrams` is plural and includes `contributors`, `diagramTop`, `reviewer`, and `threatTop: 0`
- [ ] Every cell contains both `shape` and `data.type` matching valid Threat Dragon types
- [ ] Every cell initializes `data.hasOpenThreats: false` and `data.threats: []`
- [ ] Visible labels (`label` on nodes, `labels` on edges) are populated for UI rendering