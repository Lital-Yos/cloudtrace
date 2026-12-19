# CloudTrace

**Who can actually reach what in your AWS environment – through the network and through permissions.**

CloudTrace scans an AWS environment with read-only access, models it as a graph, and computes:

- **Reachability** – whether traffic can flow from one resource to another, hop by hop, across route tables, Security Groups, NACLs, peering and Transit Gateways (including cross-region), with every rule that allowed or blocked it.
- **Blast radius** – everything an attacker could reach from a compromised resource or identity, combining network paths and IAM permissions.
- **Grounded answers** – a LangGraph query orchestrator that answers questions in plain English using only the results of the deterministic engine.

B.Sc. Computer Science final project, Cyber specialization.

## Team

| Area | Member |
| --- | --- |
| A – Data collection & test labs | Guy Khabie |
| B – Graph & IAM | Tomer Shnitzer |
| C – Network engine | Ori Peretz |
| D – Backend & AI | Anat Bartfeld |
| E – Frontend & infrastructure | Lital Yosef |

**Supervisor:** Dr. Menachem Leibovitz

## Documents

- [Design document](docs/design/CloudTrace_Design.md)

## Milestones

| Milestone | Date |
| --- | --- |
| Design | December 2026 |
| Work plan & POC definition | January 21, 2027 |
| Working POC | April 2, 2027 |
| Network engine complete | April 30, 2027 |
| IAM, blast radius & orchestrator | May 28, 2027 |
| Evaluation & final | June 20, 2027 |

## Repository layout

```
docs/        design document and figures
```

Code folders (`collector/`, `engine/`, `backend/`, `frontend/`, `labs/`, `deploy/`) will be added as development starts.
