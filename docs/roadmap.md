# ReMORA Roadmap

## Phase 1: Baseline Environment

Goal: establish the SDN testbed and verify the shared network view.

- Ryu controller runs as a baseline learning switch
- Mininet topology brings up clients and service hosts
- Real services answer basic connectivity checks
- YAML configuration drives topology and services

## Phase 2: Static Client-Specific Visibility

Goal: give trusted, unknown, and suspicious clients different service views
without changing the physical network.

- trusted clients see real services
- unknown clients see a reduced public view
- suspicious clients see decoys and canaries

## Phase 3: Adaptive Reconnaissance Workflow

Goal: model the attacker workflow used to build a network map.

- host discovery
- service discovery
- service identification
- banner verification
- web enumeration
- repeated verification

## Phase 4: Progressive Visibility Distortion

Goal: use simple heuristic recon scoring to update visibility over time.

- track unique destinations, failed connections, and closed-port probes
- observe banner grabbing and enumeration behavior
- move clients from trusted to suspicious or blocked views
- keep the approach rule-based instead of machine-learning based

## Phase 5: Attacker Network Map Construction

Goal: compare the attacker-reconstructed map with the expected ground truth.

- reconstruct discovered hosts, ports, banners, and services
- measure map accuracy and completeness
- measure map reuse and transferability

## Phase 6: Reconnaissance Utility Evaluation

Goal: quantify ReMORA's effect on reconnaissance and legitimate access.

- compare baseline, static visibility, deceptive visibility, and progressive ReMORA
- report probe waste and decoy engagement
- measure legitimate-user success
- measure RTT, throughput, and controller latency
