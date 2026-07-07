# ReMORA Roadmap

## Phase 1: Baseline Environment

Goal: establish the SDN testbed and prove that the controller, Mininet, and
service hosts work together with a shared network view.

- Ryu controller stays as a baseline learning switch
- Mininet topology brings up clients and service hosts
- Real services answer basic connectivity checks
- YAML configuration drives topology and service definitions

## Phase 1.5: Flow-Management Foundation

Goal: add reusable OpenFlow helpers before changing controller behavior.

- normal forwarding to real services
- hidden traffic via drop rules
- deceptive traffic via decoy or canary redirection
- explicit priorities and timeouts for later experiments

## Phase 2: Static Client-Specific Visibility

Goal: assign trusted, unknown, and suspicious clients different service views
without changing the physical network.

- trusted clients see real services
- unknown clients see a reduced public view
- suspicious clients see decoys and canaries

## Phase 3: Adaptive Reconnaissance Workflow

Goal: reproduce the attacker workflow used to build maps of the network.

- host discovery
- service discovery
- service identification
- banner verification
- web enumeration
- repeated verification

## Phase 4: Progressive Visibility Distortion

Goal: use simple heuristic recon scoring to change visibility over time.

- track unique destinations, failed connections, and closed-port probes
- observe banner grabbing and enumeration behavior
- move clients from trusted to suspicious or blocked views
- keep the approach rule-based instead of machine-learning based

## Phase 5: Attacker Map Construction

Goal: compare the attacker-reconstructed map with the expected ground truth.

- reconstruct discovered hosts, ports, banners, and services
- measure map accuracy and completeness
- measure map reuse and transferability

## Phase 6: Evaluation

Goal: quantify ReMORA's impact on reconnaissance and legitimate access.

- compare baseline, static visibility, deceptive visibility, and progressive ReMORA
- report probe waste and decoy engagement
- measure legitimate-user success
- measure RTT, throughput, and controller latency
