# Laboratory: the neighbours of an object against real sources (UIR-005)

It checks that the graph view finds, from **both** ends, exactly the relationships that a real source has. The real connector reads the source as the discovery identity, the real store and projection of the core publish the result, and `NeighboursReal` asks the lookup of the graph view about every object, in pages of seven. What the source has is read apart, by its administrator, with programs that share no code with the connector: `kubectl`, SQL on the catalogs, and the directory's own database.

| File | What it does |
| --- | --- |
| `neighbours.sh` | runs one comparison: `kubernetes`, `postgresql` or `directory`; its first lines say what must be running |
| `NeighboursReal.java` | discovers, publishes and prints the neighbours |
| `kubernetes_edges.py`, `postgresql_edges.sql`, `directory_edges.py` | print the relationships of the source |
| `kubernetes.yaml`, `postgresql.sql` | what is put into the source; for Active Directory it is `ad-lab.sh fixtures` and `ad-lab.sh membership` |
| `compare.py` | compares; a relationship missing from one end, added or shown twice makes it fail |
| `results/` | the results of 2026-12-27 |

For Active Directory: `admin-plane.sh seed`, then `ad-lab.sh` with `bootstrap`, `fixtures`, `identity`, `credential`, `membership fixtures`, `membership outside`, `membership foreign` and `membership generated 7 80 40`. `neighbours.sh directory` puts the controller's name into `/etc/hosts` and takes it out at the end.

**What this does not show.** The programs ask the projection, not the HTTP route: `NeighbourApiIT` compares those two. The identifiers of rules and subjects do not exist in Kubernetes, so `kubernetes_edges.py` computes them again as the documentation describes them. The directory is Samba, not Windows. Sources that change while they are read are not tried here.
