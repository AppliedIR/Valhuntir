# Capability Matrix

What an examiner does, and which components do it. Each component's page in the [component catalogue](components/gateway.md) has the detail.

| Task | Components and what each does |
|------|-------------------------------|
| Acquire and register evidence | [vhir CLI](components/vhir-cli.md): `evidence register`, `verify`, `lock` and `unlock`. [case-mcp](components/case-mcp.md): `evidence_register`, `evidence_list` and `evidence_verify` for the AI client. [sift-mcp](components/sift-mcp.md): records the output of an acquisition tool (dc3dd, ewfacquire) as acquired evidence. [Examiner Portal](components/examiner-portal.md): re-hashes registered evidence. |
| Triage | [sift-mcp](components/sift-mcp.md) and [wintools-mcp](components/wintools-mcp.md): run forensic tools on the SIFT workstation and on a Windows workstation. [forensic-knowledge](components/forensic-knowledge.md): adds caveats and corroboration to their replies. [windows-triage](components/windows-triage.md): checks Windows files, processes and persistence against clean-install baselines. [forensic-rag](components/forensic-rag.md): searches incident response knowledge. |
| Ingest and search | [opensearch-mcp](components/opensearch-mcp.md): parses and indexes evidence, and gives the AI client query tools; `vhir ingest` and the related commands do the same from the command line. [Examiner Portal](components/examiner-portal.md): an ingest writes nothing until the examiner confirms its hosts in the Hosts tab, or chooses Start now. |
| Timeline | [forensic-mcp](components/forensic-mcp.md): records timeline events as DRAFT. [opensearch-mcp](components/opensearch-mcp.md): `idx_timeline` over the indexed evidence. [sift-mcp](components/sift-mcp.md): runs the timeline tools in its catalog. |
| Findings and approval | [forensic-mcp](components/forensic-mcp.md): records findings as DRAFT, with their evidence trail and the finding skeptic's challenge. [vhir CLI](components/vhir-cli.md): `review`, `approve`, `reject` and `review --verify`. [Examiner Portal](components/examiner-portal.md): review, and decisions signed in the browser. |
| Malware hand-off | An optional REMnux server, which the AI client connects to directly, not through the [gateway](components/gateway.md): `vhir setup client` adds it to the client's MCP servers. The `vhir-malware-escalation` procedure says when to send a file there; [forensic-mcp](components/forensic-mcp.md)'s `get_procedure` serves it to clients without skills. |
| Threat intelligence | [threatintel-mcp](components/threatintel-mcp.md): looks up IOCs in the configured OpenCTI and MISP platforms, and searches OpenCTI. [opensearch-mcp](components/opensearch-mcp.md): stamps indexed data with each platform's answers. [gateway](components/gateway.md): saves each lookup's answer in the case. |
| Reporting | [report-mcp](components/report-mcp.md): builds reports from approved, verified findings and saves them in the case. [vhir CLI](components/vhir-cli.md): `report`. |
| Collaboration | [case-mcp](components/case-mcp.md): `export_bundle` and `import_bundle`. [vhir CLI](components/vhir-cli.md): `export` and `merge`. [gateway](components/gateway.md): join codes for other examiners' machines. [forensic-mcp](components/forensic-mcp.md): IDs carry each examiner's name. |

## Where each component runs

| Component | Where it runs |
|-----------|---------------|
| [Gateway](components/gateway.md) | SIFT workstation |
| [Examiner Portal](components/examiner-portal.md) | SIFT workstation, inside the gateway; used in a browser |
| [vhir CLI](components/vhir-cli.md) | SIFT workstation (`vhir join` on other machines) |
| [forensic-mcp](components/forensic-mcp.md), [case-mcp](components/case-mcp.md), [report-mcp](components/report-mcp.md), [sift-mcp](components/sift-mcp.md), [forensic-rag](components/forensic-rag.md), [windows-triage](components/windows-triage.md), [threatintel-mcp](components/threatintel-mcp.md), [opensearch-mcp](components/opensearch-mcp.md) | SIFT workstation, started by the gateway |
| [wintools-mcp](components/wintools-mcp.md) | A separate Windows workstation |
| [forensic-knowledge](components/forensic-knowledge.md) | Inside sift-mcp, forensic-mcp and, optionally, wintools-mcp |
