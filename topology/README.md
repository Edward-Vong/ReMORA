# topology

Contains Mininet topology definitions for the ReMORA testbed.

Scope split for this folder:

- Web reconnaissance now: topology definitions for the HTTP-focused summer
  testbed
- Future work starts here: topology support for SSH, database, and admin
  services after the web scope is complete

Use this folder for:
- network topology scripts
- host and switch definitions
- link setup for the SDN testbed

Do not place controller policy logic or experiment analysis here.

The topology layer creates the physical layout that ReMORA then observes and
modifies through visibility policies.
