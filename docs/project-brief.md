# Project Brief

## Core Idea

ReMORA explores per-client deceptive network views for reconnaissance resistance. The main premise is to separate service reachability from service discoverability.

Trusted clients should keep stable access to real services. Unknown or suspicious clients may receive restricted, incomplete, or deceptive views that hide services, substitute canaries, or expose decoys.

## Motivation

Attackers often begin by scanning hosts, ports, banners, and reachable services. In many networks, every client on the same segment sees the same service layout, which makes reconnaissance easier.

ReMORA aims to increase reconnaissance cost without disrupting normal access for trusted users.

## Early Visibility Profiles

| Client Type | Intended View |
| --- | --- |
| Trusted | Real services where authorized |
| Unknown | Limited or canary-oriented view |
| Suspicious | Decoy-heavy or deceptive view |

## Candidate Metrics

- Probe waste ratio
- Time to discovery
- Discovery accuracy
- False discovery rate
- Decoy engagement rate
- Legitimate-user access success rate
- Added latency or controller overhead

## Initial Scope

Start with a static per-client visibility model before adding adaptive or progressive deception.
