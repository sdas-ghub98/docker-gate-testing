# 🛡️ CIS-Docker Guard: Automated DevSecOps Compliance Gate

An automated, shift-left security orchestration utility written in Python that intercepts container assembly lifecycles to validate production builds against the **Center for Internet Security (CIS) Docker Benchmark v1.6.0** framework. 

This utility programmatically parses compliance distributions to isolate structural configuration defects—such as insecure user privileges, unhardened execution environments, and microservice leakage vectors—enforcing a strict deployment barrier before images can propagate to remote container registries.



## 🏗️ Technical Architecture & Workflow

Our pipeline enforces CIS compliance for Docker images before allowing them into the registry. 

### Visual Flowchart
```mermaid
flowchart TD
    A[Insecure Dockerfile] --> B[Local Engine Build]
    B --> C[Programmatic Scan Invocation<br><i>trivy image --compliance docker-cis</i>]
    C --> D[JSON Execution Payload]
    D --> E[cis_gatekeeper.py Engine<br><i>Parses Compliance Spec Arrays</i>]
    
    E --> F[Violations Detected]
    E --> G[Evaluation Passes]
    
    F --> F1(• Logs Control IDs<br>• Emits Remediation Guidance<br>• Hard Termination: Exit 1)
    G --> G1(• Status Code: 0<br>• Registry Release Allowed)

    style F stroke:#ff4c4c,stroke-width:2px
    style G stroke:#4caf50,stroke-width:2p
```
## ⚡ Core Compliance Gates

The orchestration engine validates metadata properties against specific industry-accepted configuration baselines, explicitly focusing on:
*   **CIS Control 4.1 (User Hardening):** Validates the inclusion of a designated non-root system user inside the execution path to mitigate potential host-namespace escapes.
*   **Vulnerability Remediation Check:** Inspects underlying distribution layer dependencies and surfaces high/critical risks that possess available vendor patches.
*   **Static Secret Discovery:** Scans environmental variables, configurations, and application directories to detect hardcoded API keys, certificates, or cloud service credentials.

---

## 🚀 Lab Installation & Local Setup

### Prerequisite Dependencies
Ensure your target environment is running a functioning Linux distribution (such as Kali Linux) with verified network configurations.

```bash
# 1. Synchronize system indexes and acquire the scanner binary
sudo apt install docker.io trivy -y

# 2. Add current user context to the engine group execution layer
sudo usermod -aG docker $USER
newgrp docker

```

### Installation

Clone the repository context and instantiate the local evaluation sandbox:

```bash
git clone [https://github.com/YOUR_USERNAME/cis-docker-guard.git](https://github.com/YOUR_USERNAME/cis-docker-guard.git)
cd cis-docker-guard
touch app.py

```

### Executing the Validation Pipeline

Trigger the automated compilation hook to evaluate the intentionally misconfigured sandbox environment:

```bash
python3 cis_gatekeeper.py

```

---

## 📊 Sample Execution Log Output

When evaluating unhardened architectures, the policy enforcement module stops deployment execution and outputs explicit control metrics directly to the system diagnostic stream:

```text
🔨 Building Docker image: vulnerable-app:local...
✅ Docker build complete.
🔍 Executing CIS Docker Compliance validation on vulnerable-app:local...
🤖 Processing logs against Center for Internet Security (CIS) rules...

--- Detected CIS Benchmark Violations ---
❌ [CIS Control 4.1] - Ensure a user for the container has been created
   ↳ Resolution Guidance: Specify a USER instruction inside the target configuration layout.

--- CIS Validation Summary ---
• Total CIS Policy Failures: 1

❌ VERDICT: FAIL. Image breaches baseline CIS distribution specifications. Pipeline blocked.

```

---

## 🛠️ Technology Spectrum

* **Orchestration Logic:** Python 3.x (`subprocess`, `json` modules)
* **Infrastructure Layer:** Docker Engine Core
* **Compliance Evaluation Frame:** Aqua Security Trivy Engine (`--compliance docker-cis`)
* **Target Metrics Standard:** CIS Docker Benchmark Specification
