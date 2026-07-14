# ReMORA Roadmap

This roadmap outlines the development plan for ReMORA, an SDN-based cyber
deception system that progressively applies client-specific visibility
distortion to reduce reconnaissance utility while maintaining legitimate
access.

Summer scope:

- focus on web reconnaissance only
- keep SSH, database, and admin references dormant for future expansion
- avoid prioritizing non-web recon workflows until the web scope is complete

Scope split:

- Web reconnaissance now: the milestone phases in this roadmap from baseline
  environment through web reconnaissance utility evaluation
- Future work starts here: SSH, database, and admin service phases after the
  web scope is complete

---

## Phase 1 - Baseline Environment

### Goal

Establish the SDN testbed and verify that all clients observe the same network
view before introducing any visibility manipulation.

### Deliverables

- Mininet topology
- Open vSwitch deployment
- Ryu controller operating as a learning switch
- YAML-driven topology and service configuration
- Real services deployed and reachable

### Completion Criteria

- Network topology launches successfully
- Controller installs forwarding rules correctly
- Clients can access intended services
- Baseline connectivity is verified
- Shared network view is established

---

## Phase 2 - Static Client-Specific Web Visibility

### Goal

Introduce static client-specific visibility policies without changing the
physical network.

### Deliverables

- Trust levels for trusted, unknown, and suspicious clients
- Visibility policy engine for HTTP targets
- Service-to-client mapping for web services
- Hidden web services
- Decoy web forwarding
- Policy-based flow management
- Dormant SSH, database, and admin service definitions left in place for
  future phases

### Completion Criteria

- Trusted clients observe the real web service view
- Unknown clients observe only the reduced public web view
- Suspicious clients observe decoy web content instead of sensitive web
  targets
- Visibility differences are enforced entirely by the controller

---

## Phase 3 - Adaptive Web Reconnaissance Workflow

### Goal

Implement a realistic attacker web reconnaissance workflow capable of
constructing an attacker web-map.

### Deliverables

- Host discovery
- HTTP service discovery
- HTTP banner and header inspection
- Status-code behavior checks
- Directory and file enumeration
- robots.txt enumeration
- Virtual-host or hostname discovery
- Endpoint discovery
- Technology fingerprinting
- Repeated verification
- Attacker web-map construction
- Tooling with Nmap, Gobuster, ffuf, curl, and nc as workflow instantiations

### Completion Criteria

- Automated reconnaissance workflow executes successfully
- Reconnaissance results are collected
- Initial attacker web-map is generated

---

## Phase 4 - Progressive Web Visibility Distortion

### Goal

Adapt each client's visibility based on observed reconnaissance behavior using
simple heuristic scoring.

### Deliverables

- Rule-based web reconnaissance scoring
- Detection of web reconnaissance behavior:
  - HTTP header and banner checks
  - Status-code probing
  - Directory and file enumeration
  - robots.txt requests
  - Hostname and virtual-host probing
  - Repeated verification
- Dynamic policy reassignment
- Progressive visibility distortion on the web surface

### Completion Criteria

- Reconnaissance score updates correctly
- Client trust level changes dynamically
- Visibility policies transition automatically
- No machine learning is required

---

## Phase 5 - Attacker Web-Map Construction

### Goal

Compare the attacker's reconstructed web-map against the ground-truth web
surface.

### Deliverables

- Automated experiment framework
- Web-map reconstruction
- Map comparison tools
- Reconnaissance utility metrics
- Visualization scripts

### Completion Criteria

- Reconstructed web-maps are generated automatically
- Accuracy and completeness are measured
- Reuse and transferability metrics are computed
- Graphs and tables are produced

---

## Phase 6 - Web Reconnaissance Utility Evaluation

### Goal

Evaluate ReMORA's effectiveness against baseline and alternative visibility
strategies.

### Deliverables

- Baseline experiments
- Static web visibility experiments
- Deceptive web visibility experiments
- Progressive ReMORA web experiments
- Performance measurements
- Statistical analysis

### Completion Criteria

- Reconnaissance utility is quantified
- Probe waste and decoy engagement are measured
- Legitimate-user success is evaluated
- RTT, throughput, and controller latency are reported
- Figures and tables are ready for publication
