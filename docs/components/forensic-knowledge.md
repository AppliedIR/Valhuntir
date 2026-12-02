# forensic-knowledge

## Purpose

- forensic-knowledge is the curated knowledge Valhuntir adds to tool output: what each Windows, Linux and macOS artifact proves and doesn't prove, how to read each tool's output, and the investigation discipline.
- It is a Python package of YAML files and a loader; it has no server of its own.
- It also renders the investigation playbooks as an Agent Skill, `vhir-playbooks`.

## Where it runs

- Inside the processes that use it: [sift-mcp](sift-mcp.md) and [forensic-mcp](forensic-mcp.md), and optionally [wintools-mcp](wintools-mcp.md).

## Interfaces

- No MCP tools and no console script.
- A Python API for looking up artifacts, tools, rules, playbooks, checkpoints, corroboration, false-positive context and collection checklists.
- `python -m forensic_knowledge.skills <folder>` writes the playbook skill.

## What it reads and writes

- It reads its YAML data from the installed package's `data/` folder, or from `FK_DATA_DIR`.
- The loader writes nothing; each lookup returns a copy.

## Data it owns

- Artifacts: 45 Windows, 8 Linux and 17 macOS entries. Each says where the artifact is, what it proves and doesn't prove, its timestamps, common misreadings, and what to corroborate it with, except two Windows entries, `hayabusa_alerts` and `volatility_memory`, which have none of these.
- Tools: 56 entries in 17 categories, from browser and carving to Volatility and the Zimmerman tools.
- Discipline: the investigation rules, checkpoints, confidence definitions, evidence standards, anti-patterns, the evidence template, the investigation framework, guidance on corroboration, false positives and tool interpretation, 4 collection checklists and 14 investigation playbooks.

## Dependencies

- PyYAML.

## Configuration

- `FK_DATA_DIR` points the loader at a different data folder.

## Security controls

- Names used to build file paths are refused if they are empty or contain `..`, `/`, `\` or a null byte.
- YAML is read with the safe loader.
- When the playbooks are rendered as a skill, text that a client could run as a command on loading is escaped.

## Limits and known gaps

- The macOS entries cover macOS 15 (Sequoia) to 26 (Tahoe); earlier versions may share paths and behaviour, but that isn't guaranteed.
- The macOS notes also say no knowledge file is guaranteed to be accurate in every case.
