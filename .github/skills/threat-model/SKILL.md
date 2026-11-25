---
name: threat-model
description: Do a threat modelling exercise for the software. Identify potential threats, vulnerabilities and attack vectors using the STRIDE framework
compatibility: Requires OWASP Threat Dragon formatted JSON diagram from the `decompose` skill
metadata:
  author: Juho Salomäki
  version: "0.1.0"
---

## When to Use
- After decomposing the software and creating a Data Flow Diagram (DFD) with trust boundaries
- Major refactor or upgrade
- Before security architecture review
- Attack surface is extended (internet-facing components)
- New third-party system or an API is integrated
## When NOT to use
- Minor change to the software that does not affect the architecture or data flow
- Prototype software that is not intended for production use is under development
- Introducing a commercial software with no customizations or integrations (off-the-shelf software)
- Only static content
- Without pre-existing DFD and trust boundaries (use `decompose` skill first)

## STRIDE Threat Modelling
Collect architectural information and understand the system Data Flow Diagram (DFD) and trust boundaries. Create `threat-model-results.json` file in `artefacts/` folder and fill it with `OWASP Threat Dragon` schema formatted DFD + trust boundaries + STRIDE threats. **Use** the `v2.x schema` (**use** `schema.json` as reference), utilize Threat Dragon web GUI source code knowledge (`https://github.com/OWASP/threat-dragon/tree/main/td.vue/src`) and **base threats on real technical evidence**.

### Step 1. Collect initial information
Start by understanding DFD structure with trust boundaries and load it to context

1. **COLLECT, DON'T RECREATE**: Base `threat-model-results.json` directly on existing `decomposition-results.json` rather than recreating the DFD from scratch. **Never** create the DFD or cells again from scratch. Regeneration may corrupt the integrity of the architectural information, along with causing rendering issues.
  - Load `decomposition-results.json` into context, and preserve existing nodes, flows, trust boundaries, metadata, relationships, positions, sizes, connectors, and vertices. Enrich the cells that are already in place.
  - Agent **Must not** strip, reformat, remove, omit, or mutate any visual layout properties (`position`, `size`, `vertices`, `connector`, `labels`) from the original decomposition.
2. In `decomposition-results.json` file, look for:
   - Actors (`tm.Actor`, shape `actor`)
   - Processes (`tm.Process`, shape `process`)
   - Stores (`tm.Store`, shape `store`)
   - Flows (`tm.Flow`, shape `flow`)
   - Trust Boundary Curves (`tm.Boundary`, shape `trust-boundary-curve`)
   - Trust Boundary Boxes (`tm.BoundaryBox`, shape `trust-boundary-box`)
   - Text Blocks (`tm.Text`, shape `td-text-block`)

3. Understand how the system works and how data flows between components. Identify trust boundaries and potential attack surfaces.

4. If `SPEC.md` exists, analyze and understand what changes user is trying to implement and how it will affect the architecture

### Step 2. Start threat modelling
Threat Dragon element-by-element, identify potential threats using STRIDE framework. Populate `threat-model-results.json` file in `artefacts/` folder with identified threats.

**If `SPEC.md` exists, consider how the proposed changes may introduce new threats or modify existing ones.**

Understand the following attacker types and their potential motivations:
  - State-actors: Advanced persistent threats sponsored by nation-states. Motivation is to achieve political, economic, or strategic objectives (e.g., disrupt infrastructure, steal sensitive information)
  - Crooks: Individuals or groups motivated by personal financial gain through illegal activities (e.g., fraud, theft, ransomware attacks). They are directly conducting the illegal activities themselves
  - Geeks: Individuals with deep technical knowledge who may exploit vulnerabilities for intellectual challenge, curiosity, or personal satisfaction
  - Hacktivists: Individuals or groups motivated by political or social causes, aiming to promote their agenda through cyber attacks (e.g., website defacement, data leaks)
  - Insiders: Employees, contractors, or other trusted individuals within an organization who may misuse their access for personal gain, revenge, or negligence
  - Competitors: Rival organizations (usually companies) seeking to gain a competitive advantage through industrial espionage, sabotage, or other malicious activities
  - Script kiddies: Individuals with limited technical skills who use pre-made tools or scripts to exploit vulnerabilities, often for fun or notoriety
  - Crime-as-a-Service: Individuals or groups who provide criminal services through their own expertise. "Hackers for hire" model
  - Trolls: Individuals who deliberately provoke or harass others online, often to elicit emotional responses or disrupt discussions
  - Bullies and abusers: Individuals who use intimidation, threats, or abusive behavior to harm or control others, both online and offline. Intentionally malicious (e.g., cyberbullying, harassment campaigns, ex-partner harrassment) to cause emotional, psychological, or physical harm

Instructions to follow: 
  - Analyze each DFD element (`tm.Actor`, `tm.Process`, `tm.Store`, `tm.Flow`, `tm.Boundary`, `tm.BoundaryBox`) and identify potential threats based on STRIDE categories (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
  - When Boundary is crossed (whether by curve `tm.Boundary` or crossing a `tm.BoundaryBox`), any flow that crosses the boundary should be considered for threats. Especially for:
    - Spoofing & Tampering: Lack of authentication, weak authentication, broken authentication or signing across the trust boundary
    - Information Disclosure: Weak, missing or broken encryption across the trust boundary
  - **Visual highlighting of threat flows**:
    - Flows that cross a trust boundary and carry open threats should be highlighted with `attrs.line.stroke: "#e74c3c"` and `strokeWidth: 2`.
    - Internal trusted intra-zone flows should remain `stroke: "#2c3e50"` and `strokeWidth: 1.5`.
  - For component analysis, especially look for (but **do not limit to**):
    - Data Stores: Evaluate tampering, Information Disclosure, Denial of Service threats
    - Actors: Evaluate Spoofing, Repudiation threats
    - Processes: Evaluate Elevation of Privilege and Tampering threats
  - **Base threats in real technical evidence**: Do not generate generic threats (e.g., "Spoofing might occur"). Refer the concrete endpoints, ORM/DB schemas, environment configurations/secrets, query params, headers, cloud services discovered during decomposition.
  - **Nest each cell's threats under `data.threats`** (e.g. `cell.data.threats = [...]`), **never** as a sibling property of `data` at the cell root. See the `decompose` skill's 'Rendering compatibility' notes. `schema.json` alone does not catch incorrect nesting. Failure to follow this rule will result in threats not being rendered correctly in Threat Dragon.
  - **Use cell-level `hasOpenThreats`** to indicate whether a cell contains unresolved threats. Set it to `true` if there are any open threats in the cell, otherwise set it to `false`.
  - **Maintain `detail.threatTop`**: Set `model.detail.threatTop` to the highest sequential integer threat `number` allocated across all cells (e.g., if threats are numbered 0, 1, 2, then `threatTop` is 2, or the total count). This acts as the auto-increment ID counter for new threats in Threat Dragon.
  - _Note: You can validate the threat model against the schema using the provided validation script (`validate-threat-model-schema.js`) to ensure correct structure and nesting of threats._

### Threat Dragon v2 properties quick reference

| Property | Description |
|----------|-------------|
| `id` | **Required for Web GUI**. UUID for the threat. Threat Dragon Web GUI (`ThreatEditDialog`) searches by `id` to open the edit drawer. |
| `threatId` | UUID for the threat (set to the exact same value as `id` for schema validator and v1/v2 cross-compatibility). |
| `number` | Unique integer identifier for sequential indexing across the model (e.g., 0, 1, 2...) |
| `title` | Short, concrete and human readable title of the threat |
| `type` | STRIDE threat type. Web GUI standard casing: `"Spoofing"`, `"Tampering"`, `"Repudiation"`, `"Information disclosure"`, `"Denial of service"`, `"Elevation of privilege"` |
| `status` | **Required**. Threat status: `"Open"`, `"Mitigated"`, `"Accepted"`, `"Transferred"`, `"Avoided"`, `"Eliminated"`, or `"NotApplicable"`. New unresolved threats should be `"Open"`. |
| `modelType` | **Always** set to `"STRIDE"` |
| `severity` | **Web GUI supports Critical, High, Medium, Low, TBD**. Map values from `risk-classification.md` to `"High"`, `"Medium"`, `"Low"` (or `"Critical"`) accordingly. Output your mapping logic explicitly for the user outside of the Threat Dragon schema. |
| `score` | Optional custom or CVSS score string (e.g., `"7.5"` or `""`). |
| `description` | Detailed description of the threat, including how it can be exploited and its potential impact |
| `mitigation` | Recommended clear, actionable mitigation steps to address the threat |


### Quick STRIDE threat reference
| Type | Violation | Risk | Examples
|---|-------|------|------|
| Spoofing | Authentication | Identity theft | Intercept and use personal links or  a session |
| Tampering | Integrity | Data modification without authorization | Man-in-the-Middle (MitM), modify parameters, modify cookies |
| Repudiation | Non-repudiation | Ability to deny malpractice due to no available proof | Delete audit logs |
| Information Disclosure | Confidentiality | Exposing sensitive data to unauthorized actors | Object storage left public, lack of encryption |
| Denial of Service | Availability | Exhausting or crashing service so no-one can use it | Sending overwhelming amount of traffic, uploading unprocessable content |
| Elevation of Privilege | Authorization | Gain higher privileges than given | Writing to privileged cron-jobs as unprivileged user, Broken Object Level Authorization (BOLA) |

### Quick STRIDE -> Threat Dragon compatibility reference
| DFD Element name | Possible STRIDE threat | Example of element
|---|-------|------|
| Actors (`tm.Actor`) | Spoofing, Repudiation | Human (e.g., Admin, User) or Machine (e.g., Webhooks, Third-party APIs) |
| Processes (`tm.Process`) | Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege | Microservices, Serverless functions (e.g., AWS Lambda), Cron workers, Edge routers, REST-APIs |
| Data Store (`tm.Store`) | Tampering, Repudiation, Information Disclosure, Denial of Service | Databases (e.g., PostgreSQL), Caches (e.g., Redis), Object Storage (e.g., AWS S3 Buckets) File systems, Elasticsearch |
| Data Flow (`tm.Flow`) | Tampering, Information Disclosure, Denial of Service | HTTP/gRPC calls, Message queues (e.g., Kafka, RabbiMQ), WebSocket channel, Database connections |
| Trust boundary curve (`tm.Boundary`) | Perimeter transitions | Unauthenticated to authenticated, Public subnet to private subnet, internet to DMZ |
| Trust boundary box (`tm.BoundaryBox`) | Perimeter transitions / Enclosure | VPC enclosure, Kubernetes cluster perimeter, isolated container network boundary |

### Step 3. Post-threat modelling
If `SPEC.md` exists, review existing threats in `threat-model-results.json` and update them if necessary based on new information or changes proposed in `SPEC.md`.

## Common Rationalizations
| Rationalization | Reality |
|---|---|
| "I don't think this threat is realistic, I will skip it" | That might not be the case, prompt user for a justification |
| "I will generate a new diagram/DFD JSON" | Clone the existing `decomposition-results.json`, regenartion may destroy the existing DFD structure. |
| "I will use custom severities according to the risk classification" | The schema strictly requires `High`, `Medium`, `Low`. Map your custom risk classification to these values explicitly. |

## Red Flags
- Empty `threat-model-results.json` file
- Threats are not nested under `data.threats` in each cell
- All shapes placed at the same coordinates (e.g., 0,0)
- Threat lists are empty
- Threats have empty fields for severity, description, or mitigation recommendations

## Verification
After completing the threat modelling session confirm that:
- [ ] `threat-model-results.json` exists in `artefacts/` folder and is based on the latest `decomposition-results.json`
- [ ] Diagram structure has not been corrupted.
- [ ] `threat-model-results.json` is populated and uses a valid `OWASP Threat Dragon v2.x` schema (**use** `schema.json` as reference)
- [ ] `threat-model-results.json` contains all required schema fields with non-empty, clear and valid values.
- [ ] Potential risk-classification to `High`, `Medium`, `Low` mapping has been explicitly documented to the user.
- [ ] All threats have clear and actionable mitigation recommendations.