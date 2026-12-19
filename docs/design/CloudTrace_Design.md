# CloudTrace

**Deterministic Cloud Data-Plane Reachability, Multi-Hop Blast Radius Analysis, and LangGraph Natural-Language Query Orchestrator**

Final project definition (design) · B.Sc. Computer Science, Cyber specialization

| | |
| --- | --- |
| **Team** | Guy Khabie · Lital Yosef · Ori Peretz · Anat Bartfeld · Tomer Shnitzer |
| **Supervisor** | Dr. Menachem Leibovitz |
| **Repository** | https://github.com/Lital-Yos/cloudtrace |

## Table of Contents

- [1. Project Description](#1-project-description)
  - [1.1 Problem Statement and Motivation](#11-problem-statement-and-motivation)
  - [1.2 Project Goal and Proposed Solution](#12-project-goal-and-proposed-solution)
  - [1.3 Core Project Deliverables](#13-core-project-deliverables)
- [2. Related Work](#2-related-work)
  - [2.1 Existing Tools](#21-existing-tools)
  - [2.2 Technologies Used](#22-technologies-used)
- [3. Functional Description / Requirements](#3-functional-description--requirements)
  - [3.1 System Functional Overview](#31-system-functional-overview)
  - [3.2 Functional Requirements](#32-functional-requirements)
  - [3.3 Non-Functional Requirements](#33-non-functional-requirements)
  - [3.4 Supported Scope](#34-supported-scope)
  - [3.5 Out of Scope](#35-out-of-scope)
  - [3.6 Stretch Goals](#36-stretch-goals)
- [4. Architecture](#4-architecture)
  - [4.1 High-Level Microservices Architecture](#41-high-level-microservices-architecture)
  - [4.2 Canonical Graph Data Model & Data Sources](#42-canonical-graph-data-model--data-sources)
  - [4.3 Each Module Description](#43-each-module-description)
- [5. Work Plan](#5-work-plan)
  - [5.1 Project Management Methodology](#51-project-management-methodology)
  - [5.2 Areas of Responsibility](#52-areas-of-responsibility)
  - [5.3 Milestones](#53-milestones)
  - [5.4 Testing and Evaluation Plan](#54-testing-and-evaluation-plan)
- [6. Client Side](#6-client-side)
  - [6.1. Usage Illustration](#61-usage-illustration)
  - [6.2. Mockup](#62-mockup)
- [7. Server Side](#7-server-side)
  - [7.1 Server Architecture, Persistence, and Security Controls](#71-server-architecture-persistence-and-security-controls)
  - [7.2 API](#72-api)
- [8. References](#8-references)

## 1. Project Description

### 1.1 Problem Statement and Motivation

Modern enterprise cloud infrastructures expand rapidly across dozens, hundreds, or even thousands of isolated cloud accounts, regions, and Virtual Private Clouds (VPCs). Within these environments, network connectivity and access governance are fragmented across heterogeneous configuration layers: subnet route tables, stateful Security Groups (SGs), stateless Network Access Control Lists (NACLs), Internet Gateways (IGWs), NAT Gateways, VPC Peering connections, Transit Gateways (TGWs), Elastic Network Interfaces (ENIs), and Identity and Access Management (IAM) users, roles, and trust policies.

In day-to-day operations, security engineers, cloud architects, and DevOps teams struggle to maintain an accurate mental or documented model of how these layers interact. Network topology is frequently captured in static diagrams (such as manually maintained draw.io files) that drift out of synchronization within days of deployment. Consequently, organizations face critical visibility gaps: teams cannot reliably answer which internal workloads are genuinely reachable from the public internet, whether an unintended route or overly broad CIDR rule bridges segmented environments, or what downstream systems an attacker could compromise if a single compute instance or IAM identity is breached. Empirical cloud breach analyses consistently demonstrate that major cloud incidents stem not from zero-day hypervisor exploits, but from latent, unmonitored combinations of network exposure and excessive IAM privileges.

### 1.2 Project Goal and Proposed Solution

CloudTrace is an automated cloud security posture and data-plane reachability analysis platform designed to answer a foundational question for security and cloud engineering teams: "Who can actually reach what?"—evaluating both effective network traffic paths (Data Plane) and identity permission chains (Control Plane) within a unified, deterministic graph model. A LangGraph orchestrator makes this model directly queryable in natural language: it translates each security question into deterministic graph queries, executes them, and returns the computed answer.

The system addresses this challenge through five integrated architectural pillars:

- **1. Concurrent Cloud Collector:** Connects to a target cloud environment (initially Amazon Web Services) via strictly read-only Cross-Account IAM credentials and concurrently ingests core network, compute, and identity resources while respecting provider API rate limits.
- **2. Cloud-Agnostic Normalization & Graph Modeling:** Transforms provider-specific API responses into a vendor-agnostic canonical schema and persists entities as nodes and directed relationships inside a property graph database, laying the structural foundation for future multi-cloud support (e.g., Azure, GCP).
- **3. Deterministic Reachability & Blast Radius Engine:** Executes deterministic graph algorithms that evaluate Longest Prefix Match (LPM) routing, CIDR overlaps, stateful Security Group rules, stateless NACL rule precedence, and multi-hop gateway/peering transitions to compute effective point-to-point reachability and unbounded (or user-bounded) multi-hop Blast Radius across network and IAM edges combined.
- **4. LangGraph Query Orchestrator:** A LangGraph multi-agent orchestrator (Reachability Agent and Blast Radius Agent) translates natural-language security questions into deterministic graph queries and tool invocations, executes them, and returns the answer. Every answer is strictly grounded in verified graph computation results rather than LLM speculation.
- **5. Interactive Visualization:** Delivers an interactive topology explorer that also hosts the orchestrator chat interface.

### 1.3 Core Project Deliverables

- **End-to-End Working Platform:** A working, microservices-based CloudTrace software platform, verified against Amazon Web Services (AWS) as the primary cloud provider.
- **Canonical Graph Model:** A vendor-agnostic graph model capable of representing network topology and IAM privilege chains without coupling core analysis algorithms to AWS-specific JSON structures.
- **Deterministic Analysis Engine:** Deterministic graph solvers supporting cross-VPC and cross-region reachability verification and combined network + IAM Blast Radius computation.
- **LangGraph Query Orchestrator:** A LangGraph multi-agent orchestration service that translates natural-language questions into deterministic graph queries and returns answers grounded in their results.
- **Web Client:** A browser-based visualization dashboard integrated with the LangGraph Query Orchestrator.
- **Validation Labs:** A suite of reproducible Infrastructure-as-Code cloud test environments seeded with intentional misconfigurations (e.g., Transit Gateway routing bypasses, asymmetric NACL/SG exposure, and IAM role assumption chains) to benchmark detection accuracy.

## 2. Related Work

### 2.1 Existing Tools

- **AWS native analyzers:** Reachability Analyzer and Network Access Analyzer are accurate but answer one point-to-point question at a time, within a single region, and ignore IAM.
- **Commercial platforms:** Wiz, Orca and Prisma Cloud build security graphs but focus on configuration and vulnerability posture rather than exact traffic-path computation; they are expensive and their algorithms are closed.
- **Open-source scanners:** Prowler, ScoutSuite, CloudQuery and Steampipe list configuration in flat tables and check individual rules, which makes multi-hop path analysis impractical.
- **Graph-based tools:** Cartography and PMapper store cloud assets or IAM as a graph but do not compute effective reachability through routing and firewall rules, and PMapper covers IAM only.

No existing tool combines exact multi-hop network reachability, network + IAM Blast Radius and grounded natural-language querying – the gap CloudTrace addresses.

### 2.2 Technologies Used

AWS SDK for Go v2 (collection), Neo4j (graph storage), Python with the standard ipaddress module (analysis engine), FastAPI and PostgreSQL (backend), LangGraph with an LLM API (query orchestrator), React with Cytoscape.js (visualization), Terraform and a local AWS emulator (test environments).

## 3. Functional Description / Requirements

### 3.1 System Functional Overview

CloudTrace provides a complete workflow for ingesting, modeling, analyzing, and querying cloud security posture. Upon registering and authenticating into the web platform, a user onboards one or more AWS accounts by deploying a least-privilege read-only Cross-Account IAM Role and providing the Role ARN and External ID. The user triggers an asynchronous environment scan, during which the Go Collector harvests network, compute, and IAM configurations across selected regions. The Normalization & Graph Builder service transforms these resources into a canonical graph stored in Neo4j while recording scan metadata in PostgreSQL.

Once a graph snapshot is committed, users interact with CloudTrace through three primary analytical modes: (1) exploring the interactive network and identity topology map with visual highlights on internet-exposed nodes; (2) running deterministic point-to-point reachability checks or multi-hop Blast Radius calculations to inspect exact allowing/blocking routing, firewall, and IAM rules; and (3) asking the LangGraph Query Orchestrator natural-language questions, which it translates into graph queries, to investigate exposure and lateral movement paths backed strictly by deterministic graph outputs.

### 3.2 Functional Requirements

| Req. ID | Requirement Name | Detailed Functional Specification |
| --- | --- | --- |
| **FR-01** | User Registration & Authentication | The system shall allow new users to register with email and password and authenticate via JWT tokens. User profiles, hashed credentials, and session metadata shall be persisted in PostgreSQL. |
| **FR-02** | Read-Only Cloud Account Onboarding | The system shall guide users through configuring a read-only Cross-Account IAM Role (with ExternalId) in AWS, validate connectivity via STS AssumeRole, and store account metadata securely in PostgreSQL. |
| **FR-03** | Asynchronous Scan Execution & Status Monitoring | Users shall be able to trigger full or targeted regional scans on demand and monitor real-time scan progress (Queued, Collecting, Normalizing, Completed, Failed) and resource counts. |
| **FR-04** | Canonical Normalization & Graph Persistence | Collected AWS resources (VPCs, Subnets, Route Tables, SGs, NACLs, IGWs, NATs, TGWs with their attachments and route tables, Peering, EC2/ENIs, RDS instances, S3 buckets, IAM Users/Groups/Roles/Policies/Instance Profiles) shall be mapped into a cloud-agnostic schema and stored as versioned snapshots in Neo4j. |
| **FR-05** | Interactive Environment Topology Map | The web UI shall render an interactive Cytoscape.js graph of resources and identities, supporting filtering by resource type, VPC, region, and automatic visual highlighting of internet-reachable assets. |
| **FR-06** | Deterministic Point-to-Point Reachability Analysis | Given a source node, destination node, and optional protocol/port, the engine shall deterministically compute whether traffic can flow by evaluating Longest Prefix Match routes, CIDR overlaps, stateful Security Groups, stateless NACL rule numbers, and gateways/peering, returning the exact hop-by-hop path or blocking rule. |
| **FR-07** | Multi-Hop Network & IAM Blast Radius Calculation | Given any starting compute resource or IAM identity and an optional maximum hop depth k (defaulting to unbounded), the engine shall traverse reachable network edges and IAM privilege/role-assumption edges to enumerate all downstream compromised assets and identities. |
| **FR-08** | LangGraph Query Orchestrator | Users shall ask free-form security questions via a chat interface powered by the LangGraph Query Orchestrator and its two agents (Reachability Agent and Blast Radius Agent). Agents must invoke deterministic graph/API tools and synthesize answers exclusively from returned results without hallucinating unverified paths. |
| **FR-09** | Audit Snapshot History & Report Export (Stretch goal) | Users shall view historical scan snapshots, compare exposure metrics across scans, and export reachability or Blast Radius findings in structured JSON format. |
| **FR-10** | Terraform Misconfiguration Validation Labs | The project shall include modular Terraform configurations capable of provisioning reproducible AWS test environments containing intentional network and IAM misconfigurations for automated verification. |

### 3.3 Non-Functional Requirements

| Category | Requirement Specification |
| --- | --- |
| **Security & Least Privilege** | CloudTrace must operate strictly with read-only permissions in customer cloud accounts (zero write/modify actions). All API endpoints require valid JWT authentication, sensitive account metadata is encrypted at rest, and AI agents enforce strict tool-output grounding. |
| **Performance & Concurrency** | The Go Collector must leverage bounded goroutine worker pools and exponential backoff jitter to scan multi-region AWS accounts without failing on API throttling; scan duration is measured as part of the evaluation (5.4). |
| **Deterministic Accuracy** | Reachability and Blast Radius computations must be deterministic and reproducible for a given graph snapshot, accurately reflecting AWS routing (LPM), stateful SG return traffic, and stateless NACL rule evaluation order. |
| **Extensibility** | The canonical Neo4j schema and Analysis Engine must remain decoupled from AWS-specific SDK structs so additional cloud providers (Azure, GCP) can be supported by implementing new Collector adapters. |
| **Containerized Portability** | Every system component (Collector, Graph Builder, Analysis Engine, LangGraph Query Orchestrator, Frontend, Neo4j, PostgreSQL) must be packaged as a Docker container run with Docker Compose during development, and deployed on a local Kubernetes cluster for the final system. |

### 3.4 Supported Scope

CloudTrace v1 supports Amazon Web Services only. The collector ingests exactly the following resource types; anything not listed is out of scope (3.5).

| Domain | Resources |
| --- | --- |
| **Network** | VPC (incl. secondary CIDRs), Subnet, Route Table (explicit and main-table association), Internet Gateway, NAT Gateway, VPC Peering Connection, Transit Gateway, TGW Attachment (VPC and inter-region peering), TGW Route Table (associations, propagations, static routes), VPC Endpoint, Load Balancer (ALB / NLB) |
| **Filtering** | Security Group (rules incl. SG-to-SG references), Network ACL (ordered entries), AWS Network Firewall (firewall policy and rule groups) |
| **Compute & data** | Network Interface (ENI), EC2 Instance, RDS DB Instance, S3 Bucket, Lambda Function |
| **Identity** | IAM Users, Groups, Roles, managed and inline policies, Instance Profiles, role trust policies, resource-based policies (e.g., S3 bucket policies) |

### 3.5 Out of Scope

- **Network:** IPv6, containers (EKS, ECS), VPN / Direct Connect. Managed prefix lists (used by gateway VPC endpoints) are resolved through GetManagedPrefixListEntries.
- **IAM:** Service Control Policies, permission boundaries and session policies. Statements with a Condition block are evaluated as conditional and flagged in the results instead of being treated as allow or deny.
- **Runtime:** CloudTrace analyses configuration, not live traffic or host-level firewalls inside instances.

These limitations are also the basis of the evasion analysis in the evaluation (5.4): an attacker who uses an out-of-scope feature can create a path that CloudTrace does not report.

### 3.6 Stretch Goals

The following are not committed and will be implemented only if time allows: scan history comparison and JSON export (FR-09), role-based access control, chokepoint recommendations, and additional cloud providers.

## 4. Architecture

### 4.1 High-Level Microservices Architecture

CloudTrace is architected as a decoupled, cloud-native microservices platform deployed inside a local Kubernetes cluster, with each service running in its own dedicated Docker container pod. This separation isolates CPU-bound graph algorithms, I/O-bound cloud API ingestion, LLM orchestration, and stateful database persistence.

The architecture comprises five primary horizontal layers:

- **1. Presentation Layer (Client Side):** A single-page React application utilizing Cytoscape.js for interactive graph visualization and interactive path exploration.
- **2. API Gateway & AI Orchestration Layer:** A FastAPI backend gateway providing RESTful endpoints, JWT authentication, scan job lifecycle orchestration, and the LangGraph Query Orchestrator, a multi-agent service communicating with an external LLM API via structured tool-calling.
- **3. Deterministic Analysis Layer:** A Python-based deterministic computation engine executing graph pathfinding, CIDR/routing evaluation, firewall rule resolution, and hybrid network + IAM Blast Radius traversals.
- **4. Data Persistence Layer:** A dual-database persistence tier combining Neo4j (for high-speed multi-hop graph storage and Cypher queries) and PostgreSQL (for relational user accounts, cloud credentials/ARNs, scan job logs, and chat histories).
- **5. Cloud Ingestion & Normalization Layer:** A high-concurrency Go Collector service and Normalization/Graph Builder pipeline interfacing with target AWS accounts (and Terraform test environments) via read-only STS AssumeRole sessions.

![Figure 1: CloudTrace End-to-End Microservices, Data-Plane Analysis, and Kubernetes Deployment Architecture.](figures/figure-1.png)

*Figure 1: CloudTrace End-to-End Microservices, Data-Plane Analysis, and Kubernetes Deployment Architecture.*

### 4.2 Canonical Graph Data Model & Data Sources

Unlike flat relational CSPM tools, CloudTrace models cloud infrastructure as a directed property graph in Neo4j. Every entity carries a canonical label, a provider-agnostic unique identifier, a scan\_id snapshot tag, and normalized attributes (such as parsed IPv4 CIDR blocks, port ranges, and structured IAM policy statements). Figure 2 illustrates the core node labels and directed relationship types.

![Figure 2: CloudTrace Vendor-Agnostic Canonical Property Graph Schema in Neo4j.](figures/figure-2.png)

*Figure 2: CloudTrace Vendor-Agnostic Canonical Property Graph Schema in Neo4j.*

|  |
| --- |
| Data Sources & Ground-Truth Benchmark Environments  **Data sources.** All data is read through read-only AWS APIs from the onboarded account: EC2 (DescribeVpcs, DescribeSubnets, DescribeRouteTables, DescribeInternetGateways, DescribeNatGateways, DescribeVpcPeeringConnections, DescribeTransitGateways, DescribeTransitGatewayAttachments, DescribeTransitGatewayRouteTables, GetTransitGatewayRouteTableAssociations, GetTransitGatewayRouteTablePropagations, SearchTransitGatewayRoutes, DescribeSecurityGroups, DescribeNetworkAcls, DescribeNetworkInterfaces, DescribeInstances, DescribeVpcEndpoints, GetManagedPrefixListEntries), ELBv2 (DescribeLoadBalancers, DescribeListeners, DescribeTargetGroups, DescribeTargetHealth), Network Firewall (ListFirewalls, DescribeFirewall, DescribeFirewallPolicy, DescribeRuleGroup), Lambda (ListFunctions), RDS (DescribeDBInstances), S3 (ListBuckets, GetBucketLocation, GetBucketPolicy) and IAM (GetAccountAuthorizationDetails, which returns users, groups, roles, instance profiles and all policy documents in one paginated call). All list calls are fully paginated.  **Snapshot format.** The collector writes a versioned JSON snapshot per scan, which the graph builder loads into Neo4j. Keeping the snapshot as a file decouples collection from analysis and allows every test to run offline from stored snapshots.  **Test environments.** Test environments are defined as code, provisioned on demand for each test run, and destroyed immediately afterwards. Day-to-day development and automated tests run against a local AWS emulator; environments the emulator cannot reproduce faithfully (e.g., cross-region Transit Gateway peering) are validated on real AWS. Each environment ships with an expected-results file listing, for chosen source/destination/port triples, whether traffic is reachable and which rule allows or blocks it. These files are the ground truth for testing and evaluation (5.4).  **Lab-1 Single VPC:** public/private subnets, IGW, NAT, permissive and restrictive SGs, a NACL that blocks return traffic.  **Lab-2 Multi-VPC:** VPC peering plus a TGW with custom TGW route tables (one VPC attached but not propagated, one isolated).  **Lab-3 Cross-region:** two TGWs in two regions connected by TGW peering.  **Lab-4 IAM chains:** instance profile → role → sts:AssumeRole chain → role with S3/RDS access, including explicit-deny and wildcard cases.  **Synthetic scale snapshots:** generated snapshots of increasing size, used for performance measurement only.  **Held-out labs:** written by a team member who did not implement the engine, used only for the final evaluation. |

### 4.3 Each Module Description

#### Module 1: Cloud Collector Service (Go)

Implemented in Go using the official AWS SDK for Go v2 (aws-sdk-go-v2), the Collector Service is responsible for rapid, fault-tolerant discovery of target cloud environments. Go was selected over Python for the production collector due to its lightweight goroutines, channels, and native concurrency primitives.

- **Sub-Module 1.1 — STS Session & Multi-Region Manager:** Exchanges the platform's base credentials for temporary, short-lived AWS credentials in the customer account using AWS STS AssumeRole with ExternalId validation, enforcing strict read-only access.
- **Sub-Module 1.2 — Concurrent Resource Discovery Workers:** Spawns parallel worker pools across enabled AWS regions to concurrently query VPC networking resources (VPCs, Subnets, Route Tables, Security Groups, NACLs, IGWs, NAT Gateways, VPC Peering, Transit Gateways with their attachments and route tables), compute and data resources (EC2 instances, ENIs, RDS instances, S3 buckets), and global IAM entities (Users, Groups, Roles, Instance Profiles, Managed & Inline Policies) via GetAccountAuthorizationDetails.
- **Sub-Module 1.3 — Pagination & Rate-Limit Controller:** Handles AWS API pagination tokens seamlessly and implements adaptive token-bucket rate limiting with exponential backoff and jitter to recover gracefully from AWS ThrottlingException responses.

#### Module 2: Normalization & Graph Builder Service

This service decouples raw cloud provider schemas from CloudTrace's analytical core, transforming raw JSON ingestion payloads into a unified property graph.

- **Sub-Module 2.1 — Vendor-Agnostic Schema Mapper:** Translates AWS-specific resource representations (e.g., AWS IpPermissions, RouteTable Associations, AssumeRolePolicyDocument) into vendor-agnostic canonical entities (:VPC, :Subnet, :RouteTable, :SecurityGroup, :NetworkACL, :Gateway, :ComputeInstance, :NetworkInterface, :TGWAttachment, :TGWRouteTable, :RDSInstance, :S3Bucket, :InstanceProfile, :IAMRole, :IAMUser, :IAMPolicy).
- **Sub-Module 2.2 — CIDR & IAM Policy Pre-Processor:** Pre-computes normalized CIDR prefix lengths, protocol/port intervals, and parsed IAM Allow/Deny statement tuples so the Analysis Engine can evaluate rules efficiently during traversal.
- **Sub-Module 2.3 — Neo4j Batch Upsert Engine:** Executes transactional UNWIND batch Cypher queries to write nodes and directed edges into Neo4j tagged with an immutable scan\_id, ensuring consistent point-in-time graph snapshots.

#### Module 3: Deterministic Analysis Engine (Python / FastAPI)

After a scan is loaded into Neo4j, the Analysis Engine loads that snapshot into memory as Python data structures (indexed by subnet, ENI and route table) and performs all CIDR, routing and rule evaluation in Python using the standard ipaddress module. Neo4j is used for storage, visualization and simple lookups; routing and rule logic is not written in Cypher. Derived results (internet-exposure flags and the network reachability edges used by Blast Radius) are computed once per snapshot and written back to Neo4j as derived relationships.

- **Sub-Module 3.1 — Rule Evaluators:** shared building blocks used by every analysis.

**Longest Prefix Match (LPM):** among all routes whose destination CIDR contains the destination IP, the route with the longest prefix length is selected; the local route wins ties, and routes in blackhole state drop traffic.

**Security Groups (stateful):** traffic is allowed if any rule of any SG attached to the ENI matches the protocol, port range and source (a CIDR containing the peer IP, or an SG reference the peer ENI belongs to). Return traffic is not checked.

**Network ACLs (stateless):** entries are evaluated in ascending rule-number order and the first match decides; if nothing matches, the default rule denies. The return direction is checked separately on ephemeral ports 1024–65535.

**Internet:** the synthetic :PublicInternet node represents any public IPv4 address; a rule matches the Internet if its CIDR contains at least one public (non-RFC 1918) address.

- **Sub-Module 3.2 — Point-to-Point Reachability Solver:** input is a snapshot, a source (ENI, instance, RDS or Internet), a destination, a protocol and a port. Output is REACHABLE, BLOCKED or UNRESOLVED, with a hop-by-hop trace naming every route and rule used. The solver checks the source SG egress rules, then walks from subnet to subnet: at each hop it selects the route by Longest Prefix Match, checks the outbound NACL and follows the route target (local, peering, TGW, IGW, NAT, VPC endpoint, load balancer or Network Firewall). For a TGW target, the solver looks up the TGW route table associated with the attachment, applies LPM again and continues to the next attachment; across regions the lookup repeats in the peer TGW's route table. At the destination it checks the inbound NACL, the SG ingress rules and the NACL rules for return traffic.

Inbound traffic from the Internet requires that the ENI has a public or Elastic IP, its subnet route table routes to an IGW attached to the VPC, the NACLs allow the traffic in both directions, and an SG rule allows the port from an internet-matching CIDR. The walk is deterministic because, for a given destination IP, every route table yields exactly one next hop; the cost of a query is proportional to the number of hops times the rules on the path.

Additional route targets and components: a gateway VPC endpoint is reached when the route matches its prefix list; an interface endpoint is modelled as an ENI with its own SGs. A load balancer is modelled as its ENIs in each subnet: reachability is checked from the client to the LB listener port, then from the LB to each registered target on the target-group port. An AWS Network Firewall endpoint that appears as a route target is traversed only if its stateless 5-tuple rules and stateful rules on IP and port allow the flow; stateful rules based on domains or payload content are reported as unresolved. A VPC-attached Lambda function is treated as a compute node with its own ENIs and SGs.

- **Sub-Module 3.3 — Internet Exposure Classifier:** after each scan, reachability from the Internet is evaluated for every ENI with a public IP on the sensitive port list {22, 3389, 80, 443, 3306, 5432, 1433, 6379}. Results are stored as exposed ports on the ENI and drive the red overlay in the topology map.
- **Sub-Module 3.4 — Hybrid Network + IAM Blast Radius:** a breadth-first search (BFS) over a derived attack graph built once per snapshot from the following edges:

| Edge | Meaning | How it is derived |
| --- | --- | --- |
| **NET\_REACH(ports)** | A compute or data node can open a connection to another on at least one sensitive port | Reachability between ENI equivalence classes (ENIs with the same subnet and the same set of SGs behave identically, so each pair of classes is evaluated once) |
| **HAS\_ROLE** | An instance can use a role's credentials | EC2 instance → instance profile → role; Lambda function → execution role |
| **CAN\_ASSUME** | Principal P can become role R | P's policies allow sts:AssumeRole on R and R's trust policy names P (or P's account) |
| **CAN\_ACCESS(level)** | A principal can read, write or administer a data store | The principal's identity policies or the bucket's resource-based policy allow S3 or RDS actions on that resource (an explicit Deny in either wins) |

IAM evaluation rules: an explicit Deny overrides any Allow; \* and ? wildcards in actions and resources are matched; statements with a Condition produce edges marked as conditional and reported separately. RDS instances are both network endpoints (reached through NET\_REACH on their port) and IAM resources (CAN\_ACCESS).

The result lists every reachable instance, data store and identity with the shortest attack path to each, separating network-only, IAM-only and mixed paths.

#### Module 4: LangGraph Query Orchestrator (LangGraph + LLM API)

Built with LangGraph, this module bridges natural language usability with the results of the deterministic Analysis Engine. It is an orchestrator, not a chat assistant on top of an LLM: it translates each question into deterministic graph queries, executes them through the Analysis Engine, and returns the computed result as the answer.

- **Sub-Module 4.1 — Supervisor & Intent Router:** Classifies incoming user prompts and routes execution either to the Reachability Agent, the Blast Radius Agent, or a combined multi-step workflow.
- **Sub-Module 4.2 — Reachability Agent:** Extracts source/target entity names and ports from natural language, resolves entity IDs against Neo4j, invokes the deterministic Reachability Solver tool, and translates the resulting hop-by-hop rule trace into clear human-readable remediation guidance.
- **Sub-Module 4.3 — Blast Radius Agent:** Identifies the seed asset/identity and optional hop limit from user queries, executes the deterministic Blast Radius tool, ranks high-impact downstream targets, and summarizes the main attack paths.
- **Sub-Module 4.4 — Grounding Verifier:** Enforces a strict system contract: agents are prohibited from answering topology or permission questions from parametric LLM memory. Every claim in the final response must cite concrete node IDs, rule IDs, and snapshot IDs returned by tool execution. Before an answer is returned, every resource ID, rule ID and verdict it mentions is checked against the tool output; an answer that mentions anything not present in the tool output is rejected and regenerated.
- **Sub-Module 4.5 — Tool-Only Access:** the agents never write or run free-form Cypher. They can only call four read-only tools exposed by the Analysis Engine: resolve\_resource(name\_or\_id), check\_reachability(src, dst, protocol, port), compute\_blast\_radius(seed, max\_depth) and list\_internet\_exposed(). If a name matches several resources, the agent asks the user to choose instead of guessing.
- **Sub-Module 4.6 — Untrusted Cloud Data:** resource names, tags and descriptions can be controlled by an attacker. They are passed to the LLM only inside clearly delimited data fields, never as instructions, and the agents have no tools that change state. Prompt-injection resistance is part of the evaluation (5.4).

#### Module 5: Control Plane API & Persistence Layer (FastAPI + PostgreSQL)

Manages user authentication (JWT), encrypted cloud account onboarding records, asynchronous scan job state machines, and REST API routing between the React frontend, Go Collector, Neo4j, and LangGraph agents.

#### Module 6: Web Client Application (React + Cytoscape.js)

Provides an interactive single-page web dashboard featuring account onboarding wizards, real-time scan progress monitors, a Cytoscape.js interactive topology canvas with exposure overlays, deterministic path/rule inspection panels, and a split-pane LangGraph Query Orchestrator chat drawer.

#### Module 7: Container Orchestration & Terraform Validation Labs

Packages all microservices into lightweight Docker images run with Docker Compose during development and orchestrated via local Kubernetes manifests for the final deployment (Deployments, StatefulSets for Neo4j/PostgreSQL, Services, ConfigMaps, and Secrets), paired with modular Terraform scripts that provision intentional cloud misconfigurations for end-to-end testing.

## 5. Work Plan

### 5.1 Project Management Methodology

The team manages day-to-day execution using Jira configured with a two-week Scrum sprint cadence, integrated with GitHub pull requests and automated CI checks. Epics map directly to CloudTrace's architectural modules, while granular user stories, acceptance criteria, bug tickets, and sprint velocity metrics are tracked continuously on the Jira board. Every task maps to a GitHub branch and pull request named with its Jira key (e.g., CT-42-lpm-evaluator) and is reviewed by another team member. A short knowledge-sharing demo at the end of each sprint ensures that every member can explain every module.

### 5.2 Areas of Responsibility

Work is divided into five areas of comparable size. Each area owner is responsible for the design, implementation, tests and evaluation of their area; tasks are re-balanced in sprint planning when needed, and each member also takes cross-area tasks.

| Area | Scope |
| --- | --- |
| **A – Data Collection** | Go collector (all resource types in 3.4, pagination, rate limiting, AssumeRole), JSON snapshot format, test environments and their expected-results files |
| **B – Graph & IAM** | Neo4j schema and graph builder, IAM policy parsing and evaluation, derived IAM edges, Blast Radius algorithm |
| **C – Network Engine** | Rule evaluators (LPM, SG, NACL), point-to-point reachability incl. peering, TGW and cross-region, internet exposure, derived network edges, engine performance |
| **D – Backend & AI** | FastAPI API, authentication, PostgreSQL, scan orchestration, LangGraph agents and tools, prompt-injection defenses |
| **E – Frontend & Infrastructure** | React + Cytoscape.js UI (all screens), Docker Compose, GitHub Actions CI (tests, linting, dependency and secret scanning), Kubernetes deployment |

Area owners, their evaluation roles and main tasks:

| Area | Member | Evaluation role |
| --- | --- | --- |
| **A** | Guy Khabie | Writes the held-out test environments |
| **B** | Tomer Shnitzer | Ablation study (network-only / IAM-only / combined) |
| **C** | Ori Peretz | Correctness metrics and baseline comparison |
| **D** | Anat Bartfeld | AI agent accuracy and prompt-injection tests |
| **E** | Lital Yosef | Performance and end-to-end tests; evaluation report coordination |

### 5.3 Milestones

The plan uses two-week sprints aligned with the course schedule. Every sprint produces a working increment that is demonstrated at the next supervisor meeting.

| Milestone | Target date | Demonstrated content |
| --- | --- | --- |
| **M0 – Design** | Dec 2026 | Approved design document and presentation; Jira and GitHub set up |
| **M1 – Work plan & POC definition** | Jan 21, 2027 | Detailed sprint plan in Jira; agreed POC scope and acceptance criteria |
| **M2 – Working POC** | Apr 2, 2027 | Labs 1–2 scanned → graph → reachability (same VPC, Internet, peering and TGW) with a hop-by-hop trace, compared with AWS Reachability Analyzer, shown in the UI |
| **M3 – Network engine complete** | Apr 30, 2027 | Cross-region TGW, VPC endpoints, load balancers, Network Firewall and NACL return path; internet-exposure overlay |
| **M4 – IAM, Blast Radius & orchestrator** | May 28, 2027 | IAM edges incl. Lambda roles and bucket policies, Blast Radius with attack paths, both agents with grounding check, chat UI |
| **M5 – Evaluation & final** | Jun 20, 2027 | Evaluation on held-out labs, security review, Kubernetes deployment, documentation and final presentation |

### 5.4 Testing and Evaluation Plan

- **Unit tests:** LPM, SG, NACL and IAM evaluators, each with positive and negative cases, run in GitHub Actions CI on every pull request.
- **Ground truth:** the expected-results file of each lab (4.2). Development uses Labs 1–4; the final evaluation uses held-out labs written by a member who did not implement the engine.
- **Correctness metrics:** for all evaluated (source, destination, port) triples – false positives (reported reachable but not), false negatives (a real path missed), precision and recall.
- **Baseline:** AWS Reachability Analyzer on single-region paths, and an open-source graph tool (Cartography) on the same labs for coverage comparison.
- **Performance:** scan time, graph build time and query time as a function of environment size (synthetic snapshots).
- **Ablation:** Blast Radius with network edges only, IAM edges only, and both combined.
- **Evasion:** scenarios that use out-of-scope features (3.5) to document which hidden paths CloudTrace cannot see.
- **LangGraph Query Orchestrator:** a fixed question set with known answers; answer accuracy and grounding-check rejections are measured, including prompt-injection scenarios that use malicious resource names and tags.

## 6. Client Side

The CloudTrace client side is engineered as a responsive single-page web application built with React, TypeScript, and Tailwind CSS, utilizing Cytoscape.js for interactive graph rendering and layout computation (Dagre/COSE-Bilkent hierarchical and compound VPC grouping). The interface is designed around rapid cognitive triage: security analysts can move seamlessly from a macro-level multi-region cloud topology down to a single Security Group or IAM policy statement, or query the environment in plain English.

### 6.1. Usage Illustration

The following four operational scenarios illustrate how security engineers and cloud architects use CloudTrace:

#### Scenario 1: Onboarding an AWS Account and Executing a Baseline Scan

A Cloud Security Engineer logs into CloudTrace and navigates to the Accounts & Scans view. CloudTrace displays a least-privilege AWS IAM Trust Policy snippet containing a unique ExternalId. After deploying the read-only role in AWS, the engineer enters the Role ARN, Account Alias, and target regions (e.g., us-east-1, eu-west-1), clicks "Verify & Connect," and triggers a baseline scan. Within seconds, live progress indicators report resource discovery from the Go Collector and graph commit metrics from Neo4j.

#### Scenario 2: Identifying Unintended Internet Exposure on the Topology Map

Opening the Topology Map view, the engineer enables the "Highlight Internet-Exposed" security overlay. CloudTrace automatically highlights five compute nodes in red that possess valid Layer-3/Layer-4 paths from 0.0.0.0/0 through an Internet Gateway, permissive Security Group ingress rules, and allowing NACL entries. Clicking a highlighted bastion host opens the Right-Side Node Inspector, revealing a forgotten TCP/22 SSH rule open to 0.0.0.0/0.

#### Scenario 3: Verifying Cross-Region Reachability Across Transit Gateway Peering

To verify whether a compromised web server in us-east-1 can communicate with a private PostgreSQL RDS database in eu-west-1, the analyst opens the Reachability & Blast Radius view, selects the web server as Source and the RDS endpoint (TCP/5432) as Target, and runs the check. Unlike native single-region tools, CloudTrace traverses the VPC route table, crosses the inter-region Transit Gateway peering attachment, evaluates destination subnet NACLs and Security Groups, and displays a hop-by-hop proof showing either the exact allowing rules or the specific rule blocking traffic.

#### Scenario 4: Investigating Hybrid Blast Radius via the LangGraph Query Orchestrator

During an incident response drill, an analyst opens the LangGraph Query Orchestrator chat drawer and asks: "If web-bastion-01 is compromised, can an attacker reach rds-prod-db in eu-west-1, and how?" The LangGraph supervisor routes the prompt to the Blast Radius Agent, which invokes the deterministic analysis API. Within seconds, the agent returns a concise, citation-backed explanation detailing the 3-hop network pivot to app-worker-02 followed by an IAM Instance Profile assumption (role/DataAdmin) that grants rds-db:connect, plus a final network hop from app-worker-02 to rds-prod-db on TCP/5432—grounded strictly in the active Neo4j snapshot.

### 6.2. Mockup

Figures 3, 4, and 5 present the graphic screen designs for CloudTrace's three core views: (1) Account Onboarding & Scan Execution, (2) Interactive Topology Map & Exposure Explorer, and (3) Deterministic Reachability / Blast Radius Analyzer paired with the LangGraph Query Orchestrator.

![Figure 3: Screen Mockup 1 — Read-Only AWS Account Onboarding Wizard and Asynchronous Scan Monitor.](figures/figure-3.png)

*Figure 3: Screen Mockup 1 — Read-Only AWS Account Onboarding Wizard and Asynchronous Scan Monitor.*

![Figure 4: Screen Mockup 2 — Interactive Cytoscape.js Topology Map with Compound VPC Boundaries and Internet Exposure Inspector.](figures/figure-4.png)

*Figure 4: Screen Mockup 2 — Interactive Cytoscape.js Topology Map with Compound VPC Boundaries and Internet Exposure Inspector.*

![Figure 5: Screen Mockup 3 — Multi-Hop Attack Path (Network + IAM) & Blast Radius Breakdown Alongside the Grounded LangGraph Query Orchestrator.](figures/figure-5.png)

*Figure 5: Screen Mockup 3 — Multi-Hop Attack Path (Network + IAM) & Blast Radius Breakdown Alongside the Grounded LangGraph Query Orchestrator.*

## 7. Server Side

### 7.1 Server Architecture, Persistence, and Security Controls

On the server side, CloudTrace runs as a set of isolated microservices orchestrated on Kubernetes. Internal service-to-service communication occurs over private ClusterIP DNS endpoints, while external client traffic enters exclusively through the FastAPI gateway.

- **PostgreSQL Relational Schema:** Stores structured operational state across five core tables: users (id, email, password\_hash, role, created\_at), cloud\_accounts (id, user\_id, provider, aws\_account\_id, role\_arn, external\_id\_enc, regions, status), scan\_jobs (id, account\_id, status, started\_at, completed\_at, resource\_counts\_json, error\_log), chat\_sessions (id, user\_id, snapshot\_id, created\_at), and chat\_messages (id, session\_id, sender, content, tool\_trace\_json, timestamp).
- **Neo4j Indexing & Snapshot Isolation:** Maintains composite uniqueness constraints on (:Resource {canonical\_id, scan\_id}) and property indexes on cidr\_block, private\_ip, public\_ip, and arn to accelerate resource lookups.
- **Read-only access:** the customer role uses AWS read-only managed policies (SecurityAudit / ViewOnlyAccess) and requires an ExternalId, which prevents another tenant from tricking CloudTrace into reading an account it was not given (confused-deputy protection). Credentials obtained through AssumeRole are short-lived and never stored.
- **Secrets:** CloudTrace's own AWS credentials, the LLM API key, database passwords and the JWT signing key are provided through environment variables / Kubernetes Secrets and never committed to Git; CI runs a secret scanner on every pull request.
- **Least privilege inside the system:** only the Graph Builder and the Analysis Engine write to Neo4j; the API Gateway and the AI agents open read-only sessions. PostgreSQL users are separated in the same way.
- **Authentication:** passwords are hashed with a slow hash (bcrypt/Argon2); JWTs are short-lived; all endpoints except register and login require authentication.
- **Input validation and logging:** all request bodies are validated with Pydantic schemas; errors returned to clients contain no internal details; logs never include credentials, tokens or policy documents.
- **Supply chain:** dependency vulnerability scanning (pip-audit, npm audit, govulncheck) and static analysis (Semgrep) run in CI.
- **AI-specific:** prompt injection through cloud metadata is handled as described in Module 4 (tool-only access, delimited untrusted data, grounding check).

### 7.2 API

The FastAPI backend exposes a versioned RESTful JSON API under /api/v1. All endpoints (except /auth/register and /auth/login) require an Authorization: Bearer <jwt\_token> header.

| Method | Endpoint | Description | Auth |
| --- | --- | --- | --- |
| **POST** | /api/v1/auth/register | Register a new security analyst or admin user account. | Public |
| **POST** | /api/v1/auth/login | Authenticate user credentials and issue a signed JWT access token. | Public |
| **POST** | /api/v1/accounts | Onboard a cloud account (AWS Role ARN, ExternalId, regions) and verify STS AssumeRole. | JWT |
| **GET** | /api/v1/accounts | List all connected cloud accounts and latest scan summary metrics. | JWT |
| **POST** | /api/v1/scans | Trigger an asynchronous Go Collector + Graph Builder scan for an account. | JWT |
| **GET** | /api/v1/scans/{scan\_id} | Retrieve real-time scan status, phase progress, and ingested node/edge counts. | JWT |
| **GET** | /api/v1/graph/{scan\_id}/topology | Fetch Cytoscape-formatted nodes, VPC compound groups, edges, and internet-exposed flags. | JWT |
| **POST** | /api/v1/analysis/reachability | Compute deterministic multi-hop reachability between source and destination nodes. | JWT |
| **POST** | /api/v1/analysis/blast-radius | Compute hybrid Network + IAM Blast Radius from a seed resource/identity up to depth k. | JWT |
| **POST** | /api/v1/agents/chat | Submit a natural-language question to the LangGraph Reachability/Blast Radius agents. | JWT |

## 8. References

[1] Amazon Web Services, "AWS VPC Reachability Analyzer User Guide," AWS Documentation, 2025. https://docs.aws.amazon.com/vpc/latest/reachability/

[2] Amazon Web Services, "AWS Network Access Analyzer User Guide," AWS Documentation, 2025. https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/

[3] Amazon Web Services, "AWS SDK for Go v2 Developer Guide," AWS Documentation, 2025. https://aws.github.io/aws-sdk-go-v2/docs/

[4] Neo4j, Inc., "Neo4j Graph Data Science & Cypher Query Language Reference Manual (v5)," 2025. https://neo4j.com/docs/

[5] LangChain AI, "LangGraph: Multi-Agent Stateful Orchestration Framework Documentation," 2025. https://langchain-ai.github.io/langgraph/

[6] M. Franz et al., "Cytoscape.js: A Graph Theory Library for Visualisation and Analysis," Bioinformatics, vol. 32, no. 2, pp. 309–311, 2016.

[7] CNCF, "Cartography: Consolidate Infrastructure Assets and Relationships in a Neo4j Graph," GitHub Repository. https://github.com/cartography-cncf/cartography

[8] NCC Group, "PMapper (Principal Mapper): A Script and Library for Identifying Risks in AWS IAM Configurations," GitHub Repository. https://github.com/nccgroup/PMapper

[9] CloudQuery & Turbot, "CloudQuery Open-Source Cloud Asset Inventory & Steampipe SQL Query Engine," 2025. https://www.cloudquery.io/

[10] HashiCorp, "Terraform AWS Provider Documentation — Infrastructure as Code," 2025. https://registry.terraform.io/providers/hashicorp/aws/latest/docs
