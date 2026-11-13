# 🛡️ CyberTriage AI: Demonstration vs. Production Architecture & AI/RAG Roadmap

> **Document Type:** Production Architecture Specification & AI/RAG Strategy Document  
> **Status:** Active Blueprint / Executive & Technical Briefing  
> **Target Audience:** Security Leadership (CISO, VP Security), AI/ML Engineers, DevSecOps Architects  

---

## 1. Executive Notice: Demonstration vs. Production Reality

### 1.1 Purpose of the Current Codebase
The current repository is a **high-fidelity architectural demonstration and functional prototype**. It is designed to prove:
1. **The Schema-First Intelligence Pattern**: Eliminating non-deterministic AI chatbot chatter in favor of strict Pydantic v2 data contracts.
2. **The 7 Core Intelligence Dimensions**: Standardizing vulnerability explanations, technical/business impact, blast radius, evidence interpretation, developer-ready code diffs, executive briefs, and transparent confidence scoring.
3. **Dual-Audience Value Delivery**: Simultaneously serving C-level executives (strategic, financial, and compliance risk) and software engineers (syntax-level patches and verification commands).
4. **Integration Readiness**: Emitting JSON payloads ready for ingestion into Jira, ServiceNow, GitHub PRs, and SOAR playbooks.

### 1.2 What the Current Demonstration Uses
- **Dataset**: A benchmark suite of 15 sanitized security findings (`data/findings.json`) representing real-world attack vectors (Log4Shell, BOLA, CSPM leaks, SQLi, SSRF, Deserialization, etc.).
- **Engine**: Zero-cost deterministic expert knowledge engine combined with standard foundation LLM adapters (OpenAI, Gemini, Anthropic, Ollama).
- **Context Injection**: Direct prompt template interpolation with structured system prompts.

---

## 2. High-Level Comparison: Demo Prototype vs. Real-World Production

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 CYBERTRIAGE AI SYSTEM EVOLUTION                                 │
├────────────────────────────────┬────────────────────────────────────────────────────────────────┤
│    CURRENT DEMONSTRATION       │                    REAL-WORLD PRODUCTION                       │
├────────────────────────────────┼────────────────────────────────────────────────────────────────┤
│ • Benchmark JSON dataset       │ • Real-time streaming ingestion (Kafka, Webhooks, AWS, Wiz)    │
│ • Static prompt interpolation  │ • Enterprise Security GraphRAG (Knowledge Graph + Hybrid)      │
│ • Foundation LLM / Heuristics  │ • Fine-Tuned Cybersecurity LLMs (LoRA/DPO) + Multi-Agent Teams │
│ • Generic code diff patches    │ • AST-aware repo-native patching validated by linters/compilers│
│ • Local web UI & JSON export   │ • Bi-directional SOAR/ASPM integration & Auto-PR creation      │
│ • Single-node execution        │ • Distributed, air-gapped, zero-data-retention VPC deployment  │
└────────────────────────────────┴────────────────────────────────────────────────────────────────┘
```

| Dimension | Demonstration System (Current) | Real-World Production System (Target) |
| :--- | :--- | :--- |
| **Ingestion Pipeline** | Static JSON file + REST sandbox endpoint | Streaming connectors to Prisma Cloud, Snyk, Wiz, CrowdStrike, GitHub Advanced Security, AWS Security Hub, and SIEMs |
| **AI Model Architecture** | Prompt-engineered commercial LLMs (GPT-4o, Gemini 1.5, Claude 3.5) / Offline fallback | Domain-adapted, fine-tuned **CyberSec-LLMs** (70B/8B parameter models) with specialized safety guardrails and multi-agent coordination |
| **Knowledge Grounding** | In-memory prompt rules & static heuristics | **Dynamic Hybrid Security GraphRAG** with real-time live vulnerability feeds, compliance matrices, and customer codebase ASTs |
| **Patch Generation** | Generalized diffs based on vulnerability pattern | **AST-verified code patches** generated against the exact target repository, validated with syntax checkers and unit tests |
| **Blast Radius Calculation**| Heuristic rule evaluation | **Live Cloud Asset & Identity Graph traversal** (IAM permissions, network topology, VPC routing, data sensitivity classification) |
| **Data Privacy & Governance**| Local execution or direct API calls | **Zero Data Retention (ZDR)**, local air-gapped SLM support, automated secret/PII sanitization before inference |
| **Action & Execution** | Dashboard display & JSON/Markdown/HTML export | Automated GitHub/GitLab Pull Request creation, Jira ticket sync, SOAR playbook triggering, and rollback management |

---

## 3. What Type of AI Will Be Developed in the Real System

The production system will not rely on a single prompt or monolithic LLM. It will deploy a **hierarchical multi-agent AI architecture** powered by specialized, fine-tuned models.

```mermaid
graph TD
    subgraph IngestionLayer ["1. Live Ingestion & Telemetry Sanitization"]
        RawAlerts["Raw Scanner Telemetry<br/>(SARIF, DAST, CSPM, SIEM, CloudTrail)"]
        Sanitizer["PII & Secret Sanitization Engine<br/>(Masks tokens, PII, internal IPs)"]
    end

    subgraph AgentOrchestration ["2. Multi-Agent Security Reasoning Engine"]
        Orchestrator["Security Triage Orchestrator Agent"]
        ThreatIntelAgent["Threat Intel & Exploitability Agent<br/>(EPSS, CISA KEV, PoC verification)"]
        ASTPatchAgent["AST Code Patching Agent<br/>(Language-specific AST analysis)"]
        BlastRadiusAgent["Cloud Topology & Blast Radius Agent<br/>(IAM & Network Graph analysis)"]
        CriticAgent["Adversarial Critic & Verification Agent<br/>(Validates patch safety & schema)"]
    end

    subgraph SpecializedModels ["3. Domain-Specialized Model Layer"]
        FineTunedLLM["Fine-Tuned CyberSec-LLM (70B)<br/>(Trained on CVEs, Patches & Secure Coding)"]
        LocalSLM["Air-Gapped Edge SLM (8B / vLLM)<br/>(For on-prem/sensitive telemetry)"]
        EmbeddingModel["Domain-Tuned Security Embedder<br/>(BGE-Large fine-tuned on SecTriplets)"]
    end

    subgraph GraphRAGLayer ["4. Enterprise Security GraphRAG"]
        VectorDB["Hybrid Vector DB (Qdrant/Milvus)<br/>(CVEs, GHSA, Standards, Policies)"]
        KnowledgeGraph["Security Knowledge Graph (Neo4j)<br/>(Code Call Graphs, Cloud IAM, Infra)"]
    end

    subgraph ActionLayer ["5. Enterprise Action & Integration"]
        PRBot["Automated Git PR Engine (Diff & Verification)"]
        JiraSOAR["Jira / ServiceNow / SOAR Ticket Routing"]
        Dashboard["SOC / CISO Real-Time Command Center"]
    end

    RawAlerts --> Sanitizer
    Sanitizer --> Orchestrator

    Orchestrator <--> ThreatIntelAgent
    Orchestrator <--> ASTPatchAgent
    Orchestrator <--> BlastRadiusAgent
    Orchestrator <--> CriticAgent

    ThreatIntelAgent <--> GraphRAGLayer
    ASTPatchAgent <--> GraphRAGLayer
    BlastRadiusAgent <--> GraphRAGLayer

    AgentOrchestration <--> SpecializedModels

    CriticAgent --> PRBot
    CriticAgent --> JiraSOAR
    CriticAgent --> Dashboard
```

### 3.1 Tier 1: Domain-Specific Fine-Tuned Security Models (`CyberSec-LLM`)
Instead of relying purely on generic foundation models, we will build and fine-tune dedicated models:
- **Base Backbones**: Llama-3-70B-Instruct, Mistral-Large, and DeepSeek-Coder-V2.
- **Fine-Tuning Methodology**:
  - **Supervised Fine-Tuning (SFT / LoRA / QLoRA)**: Trained on 500,000+ curated pairs of raw vulnerability telemetry, corresponding source code snippets, and verified security patches.
  - **Direct Preference Optimization (DPO)**: Aligns the model to prioritize safe remediation patterns, strictly reject hallucinated CVE IDs, and penalize code patches that introduce secondary vulnerabilities (e.g., fixing SQLi by creating a DoS condition).
  - **Structured Decoding**: Hard-constraining model token generation using formal grammar engines (e.g., Guidance / Outlines) to guarantee 100% adherence to the 7-dimension Pydantic schema.

### 3.2 Tier 2: Multi-Agent Collaborative Task Force
A coordinated squad of specialized AI agents handles different aspects of triage:
1. **Ingestion & Normalization Agent**: Parses SARIF 2.1.0, OpenAPI definitions, AWS GuardDuty findings, and Snyk/Wiz outputs into normalized AST structures.
2. **Threat Intelligence & Exploitability Agent**: Queries live EPSS (Exploit Prediction Scoring System), CISA KEV (Known Exploited Vulnerabilities), and public exploit repositories to compute real-world exploit likelihood.
3. **AST Code Patching Agent**: Clones the specific branch, parses the Abstract Syntax Tree (AST), replaces insecure function calls with language-idiomatic defensive patterns, and validates formatting.
4. **Blast Radius & Topology Agent**: Traverses the cloud infrastructure graph to determine if an exposed service has direct access to production database credentials, customer PII buckets, or VPC peering links.
5. **Adversarial Critic & Verification Agent**: Acts as an automated red-teamer. It inspects the patch generated by the Patching Agent, tests it against edge cases, and verifies that no functional regressions or new security holes are created.

### 3.3 Tier 3: Small Language Models (SLMs) for Air-Gapped / High-Security On-Premises
- Quantized 8B models (e.g., Llama-3-8B-Sec-GGUF running on vLLM / TensorRT-LLM) deployed inside client VPCs or isolated environments.
- Ensures zero telemetry or proprietary source code leaves the customer's security boundary.

---

## 4. What RAG We Will Train & Build: Enterprise Security GraphRAG

A standard naive RAG (simple vector chunking + cosine similarity) fails in cybersecurity because security reasoning requires **relational understanding** (e.g., "Does Service A have IAM role B that grants read access to S3 Bucket C containing PCI data?").

We will develop a **Hybrid Security GraphRAG** combining dense vector retrieval, lexical keyword search, and graph traversal.

```mermaid
graph LR
    subgraph QueryProcessing ["Query Processing"]
        Alert["Incoming Finding Telemetry"] --> EntityExtractor["Security Entity & Dependency Extractor"]
    end

    subgraph HybridRetrieval ["Multi-Modal Retrieval Engine"]
        EntityExtractor --> DenseSearch["1. Dense Vector Search<br/>(Semantic Concepts & Advisory Text)"]
        EntityExtractor --> SparseSearch["2. BM25 Sparse Search<br/>(Exact CVEs, Function Names, Errors)"]
        EntityExtractor --> GraphTraversal["3. GraphRAG Traversal<br/>(Dependency Trees, IAM Paths, Blast Radius)"]
    end

    subgraph RerankingLayer ["Reranking & Compression"]
        DenseSearch --> RRF["Reciprocal Rank Fusion (RRF)"]
        SparseSearch --> RRF
        GraphTraversal --> ContextAssembly["Graph Subgraph Extraction"]
        RRF --> CrossEncoder["Fine-Tuned Cross-Encoder Reranker<br/>(BGE-Reranker-Large-Sec)"]
        ContextAssembly --> CrossEncoder
    end

    subgraph Synthesis ["Reasoning & Validation"]
        CrossEncoder --> AugmentedPrompt["Enriched Grounded Context"]
        AugmentedPrompt --> CyberLLM["CyberSec-LLM Reasoning Layer"]
        CyberLLM --> CriticGate["Self-Correction & Citation Verification"]
    end
```

### 4.1 What Data & Corpora We Will Index and Train On

The RAG knowledge base will continuously ingest and index 5 critical knowledge corpora:

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             SECURITY RAG KNOWLEDGE BASE CORPORA                                  │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. GLOBAL VULNERABILITY & EXPLOIT INTELLIGENCE                                                   │
│    • National Vulnerability Database (NVD / CVE)                                                 │
│    • GitHub Security Advisories (GHSA) & GitLab Advisory DB                                      │
│    • CISA Known Exploited Vulnerabilities (KEV) Catalog                                         │
│    • Exploit Prediction Scoring System (EPSS) real-time feeds                                    │
│    • Exploit-DB, Metasploit, and Nuclei vulnerability templates                                 │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 2. TAXONOMIES, FRAMEWORKS & SECURE CODING STANDARDS                                              │
│    • MITRE ATT&CK Enterprise Matrix (Tactics, Techniques, Sub-techniques)                       │
│    • MITRE D3FEND Countermeasure Knowledge Base                                                  │
│    • OWASP Top 10 (Web, API, LLM, Cloud), ASVS 4.0, and Proactive Controls                      │
│    • CWE (Common Weakness Enumeration) dictionary & relationship trees                           │
│    • CERT & SEI Secure Coding Standards for Java, C++, Python, Go, TypeScript                    │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 3. REGULATORY COMPLIANCE & GOVERNANCE POLICIES                                                   │
│    • PCI-DSS v4.0 Requirement Specs                                                              │
│    • HIPAA Security & Privacy Rule Controls                                                      │
│    • GDPR Article 32 Technical & Organizational Measures                                         │
│    • ISO/IEC 27001:2022 Control Annexes                                                          │
│    • SOC 2 Type II Trust Services Criteria                                                       │
│    • CIS Benchmarks (AWS, Azure, GCP, Kubernetes, Linux)                                         │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 4. ENTERPRISE CODEBASE & INFRASTRUCTURE TOPOLOGY                                                 │
│    • Repository Abstract Syntax Trees (ASTs) & Symbol Definition Graphs                          │
│    • Software Bill of Materials (SBOMs - CycloneDX & SPDX)                                       │
│    • Infrastructure as Code (IaC) Topology (Terraform, Helm, Kubernetes Manifests)               │
│    • Cloud Asset Inventory (AWS Config, GCP Asset Inventory, Azure Resource Graph)              │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 5. HISTORICAL TRIAGE & INCIDENT MEMORY                                                           │
│    • Enterprise historical Jira/ServiceNow security tickets & resolutions                        │
│    • Accepted developer pull request remediation diffs                                           │
│    • Security team false-positive overrides and disposition rationales                           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 4.2 The RAG Architecture Specifications

#### 1. AST-Aware & Advisory-Specific Chunking
- Standard fixed-size chunking breaks code and security advisories. We implement **semantic-boundary chunking**:
  - **Code files**: Chunked along function/class boundaries with AST metadata preserved in chunk headers.
  - **Security Advisories**: Chunked into distinct structured sections: `Affected Versions`, `Root Cause`, `Exploit Vector`, and `Official Mitigation`.
  - **Compliance Policies**: Chunked by individual requirement IDs with hierarchical parent clause context attached.

#### 2. Fine-Tuning Domain Embeddings (`SecEmbedding-v1`)
- Off-the-shelf embedding models struggle with specific technical identifiers like `CVE-2021-44228` vs `CVE-2021-44229` or method names like `readObject()` vs `writeObject()`.
- We fine-tune embedding models (e.g., `BAAI/bge-large-en-v1.5` or `text-embedding-3-large`) using a **Contrastive Triplet Loss Pipeline**:
  - **Anchor**: Vulnerability description & scanner telemetry.
  - **Positive**: Exact code patch, official advisory remediation, and MITRE countermeasure.
  - **Negative**: Unrelated vulnerability patch or generic non-security code refactor.

#### 3. Security Knowledge Graph (GraphRAG in Neo4j)
- Nodes: `Service`, `Repository`, `Package`, `Vulnerability (CVE)`, `CWE`, `CloudResource`, `IAMRole`, `ComplianceControl`, `DataClassification`.
- Relationships:
  - `(:Repository)-[:DEPENDS_ON]->(:Package)-[:AFFECTED_BY]->(:Vulnerability)`
  - `(:Service)-[:RUNS_IN]->(:CloudResource)-[:HAS_ROLE]->(:IAMRole)-[:CAN_READ]->(:S3Bucket {contains: "PII"})`
- Enables multi-hop queries during triage:
  > *"Find all microservices in the payment cluster that import `log4j-core < 2.17.1` AND are attached to an internet-facing Load Balancer."*

#### 4. Hybrid Search & Cross-Encoder Reranking
- **Stage 1 (Retrieval)**: Runs parallel Dense Vector Search (Qdrant) + BM25 Sparse Search + Graph Subgraph Extraction.
- **Stage 2 (Fusion)**: Combines results via Reciprocal Rank Fusion (RRF).
- **Stage 3 (Reranking)**: Uses a fine-tuned Cross-Encoder model (`BGE-Reranker-Large-Sec`) to score the top 50 candidates down to the top 5 highest-relevance contexts.

#### 5. Self-Reflective Corrective RAG (CRAG) & Hallucination Guardrails
- **Grounding Verifier**: Compares the LLM's generated explanation and patch against the retrieved sources. If the patch introduces an unknown library or references a non-existent version, the pipeline rejects the output and re-prompts the model with strict negative constraints.
- **Syntax Validator**: Executes an automated dry-run compilation / AST parse of the generated code patch before returning the final JSON.

---

## 5. Enterprise Integration & Production Rollout Roadmap

```mermaid
gantt
    title CyberTriage AI: Production Engineering Roadmap
    dateFormat  YYYY-MM-DD
    section Phase 1: Prototype
    Architecture Design & 7 Dimensions      :done,    p1_1, 2026-08-01, 2026-08-20
    Benchmark Dataset & Schema Enforcement   :done,    p1_2, 2026-08-21, 2026-09-15
    Dual-Audience Web Sandbox Engine         :done,    p1_3, 2026-09-16, 2026-09-21
    section Phase 2: Knowledge & RAG
    Security Corpus Ingestion (CVE, KEV, MITRE):active, p2_1, 2026-09-22, 2026-10-31
    SecEmbedding Fine-Tuning (Triplet Loss) :        p2_2, 2026-10-15, 2026-11-15
    GraphRAG Infrastructure (Neo4j + Qdrant) :        p2_3, 2026-11-01, 2026-12-15
    section Phase 3: Specialized AI
    CyberSec-LLM SFT & LoRA Training        :        p3_1, 2026-12-01, 2027-01-31
    Multi-Agent Orchestration & AST Patching:        p3_2, 2027-01-15, 2027-02-28
    Adversarial Critic & Hallucination Gating:       p3_3, 2027-02-15, 2027-03-31
    section Phase 4: Production Scale
    Live Connectors (Wiz, Snyk, AWS, Prisma):        p4_1, 2027-03-01, 2027-04-30
    Automated Git PR & SOAR Remediation     :        p4_2, 2027-04-15, 2027-05-31
    On-Prem Air-Gapped SLM Deployment Pack  :        p4_3, 2027-05-15, 2027-06-30
```

### Phase 1: Prototype & Schema Baseline *(Completed)*
- Establish 7-dimension intelligence standard.
- Build Pydantic v2 strict serialization contracts.
- Deliver functional interactive SOC dashboard and API sandbox.

### Phase 2: Security GraphRAG & Corpus Foundation *(Months 1–3)*
- Ingest 250,000+ CVEs, GHSAs, CISA KEV entries, and MITRE ATT&CK/D3FEND mappings.
- Deploy Qdrant vector database and Neo4j security knowledge graph.
- Train domain-specific embedding and cross-encoder reranking models.

### Phase 3: Fine-Tuning & Multi-Agent Orchestration *(Months 3–6)*
- Fine-tune CyberSec-LLM (70B/8B) on security remediation datasets with DPO alignment.
- Implement AST-aware patching agents with automated code syntax verification.
- Deploy adversarial critic agents for zero-hallucination verification.

### Phase 4: Enterprise Pipeline Integration & Auto-Remediation *(Months 6–9)*
- Direct bi-directional integration with Wiz, Prisma Cloud, Snyk, GitHub, Jira, and ServiceNow.
- Auto-PR engine generating verified Git pull requests with code diffs and regression test suites.
- Packaging for on-premise air-gapped deployment via Helm / Kubernetes with zero data egress.

---

## 6. Summary: Key Takeaways for Leadership & Engineering

1. **What this repository proves today**: That security telemetry can be transformed deterministically into strongly typed, dual-audience (Executive + Developer) actionable intelligence without brittle chatbot conversations.
2. **What AI will power the real system**: A combination of fine-tuned domain models (`CyberSec-LLM`), local air-gapped SLMs, and an orchestrated multi-agent team (Patching, Threat Intel, Blast Radius, Critic).
3. **What RAG will be built**: An **Enterprise Security GraphRAG** combining live global vulnerability intelligence (NVD, KEV, EPSS), compliance frameworks (PCI-DSS, GDPR), and the organization's own codebase AST and cloud infrastructure topology graphs.
4. **The Ultimate Value**: Reducing Mean Time to Remediate (MTTR) from weeks to minutes, eliminating developer triage friction, and providing CISOs with instant, quantified business risk visibility.
