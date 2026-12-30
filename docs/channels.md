# Channels between the components

Every channel that leaves a program is encrypted, and the program checks who is at the other end. What stays without TLS stays inside one computer, and the program refuses to do otherwise.

## 1. The table

`infra/admin-plane/tests/test_channels.py` compares it with the Compose file and with the default configuration of the programs, and `startup_check.py` with the ports that are really open. A port that is not here makes them fail.

Ports that something opens:

| Port | Who listens | Who connects | Address | Protection | How the other side is known |
| --- | --- | --- | --- | --- | --- |
| 8080 | core | the browser; the console's development server | 127.0.0.1 | **none** (HTTP) | Access token of Keycloak |
| 8081 | read plane, health only | whoever watches it | 127.0.0.1 | **none** (HTTP) | Not known: says only whether it is alive and ready |
| 8082 | executor, health only | whoever watches it | 127.0.0.1 | **none** (HTTP) | Not known: says only whether it is alive and ready |
| 8083 | authority, approval pages | the browser | 127.0.0.1 | **none** (HTTP) | Session after a sign-in at Keycloak |
| 8443 | core, ingest | read planes, verifier | 127.0.0.1, or one private address in a lab | TLS 1.3 | Certificates of both sides |
| 8444 | authority, service port | core, executor | 127.0.0.1 | TLS 1.3 | Certificates of both sides |
| 8180 | Keycloak | the browser, core, authority, the lab's commands | 127.0.0.1 | TLS 1.3 | The lab's certificate authority and the name `localhost`; who asks signs in, or shows the client's secret |
| 15432 | database of the core | core, `maintenance.py` | 127.0.0.1 | TLS | Exactly one certificate; password by SCRAM |
| 15433 | database of the authority | authority, `maintenance.py` | 127.0.0.1 | TLS | Exactly one certificate; password by SCRAM |
| 15434 | database of the executor | executor, `maintenance.py` | 127.0.0.1 | TLS | Exactly one certificate; password by SCRAM |
| 4200 | development server of the console | the browser; it passes `/api` on to 8080 | 127.0.0.1 | **none** (HTTP) | Not known. For development only |

The port of the metrics (`IDENTIVYR_METRICS_PORT`) has no default: when it is set, it is on 127.0.0.1, without TLS and without a password.

Channels without a port on this computer:

| From | To | Protection | How the other side is known |
| --- | --- | --- | --- |
| Keycloak | its own database, on a network of the containers | TLS 1.3 | Exactly one certificate; password by SCRAM. The port is not published |
| Read plane, executor, verifier | API of Kubernetes | TLS 1.2 or 1.3 | Certificate authority of the cluster; token of the service account |
| Read plane | PostgreSQL | TLS | Certificate authority and name; certificate of the client |
| Read plane | Active Directory | TLS 1.3 (LDAPS) | Certificate authority and name; name and password, inside TLS |
| Read plane | Keycloak of the organisation, read as a source (ADR-061). Not the Keycloak of the administrators, on 8180 | TLS 1.3 | Certificate authority and name; the client's secret, inside TLS |
| Read plane | midPoint, read as a source (ADR-063) | TLS 1.3 | Certificate authority and name; name and password, inside TLS |

## 2. What stays without TLS, and why it stays on one computer

The browser talks to the console and to the approval pages over HTTP on 127.0.0.1. Nothing leaves the computer. The authority of [§4](#4-the-browser) could sign for these pages too, and then a false page of another user would show a warning ([§6](#6-residual-risks-not-accepted), risk 1). That is not done.

So the four programs accept only an address of this computer in `IDENTIVYR_BIND_ADDRESS`. With another one they do not start:

```text
server.address (IDENTIVYR_BIND_ADDRESS) must be an address of this computer only, such as 127.0.0.1: the port has no TLS.
```

**Up to v1.0.3 another address was accepted.** If yours is another one, change it before you stop the old programs ([§5](#5-upgrade)). To serve other computers, put a program that speaks TLS in front, on the same computer.

## 3. Keycloak

`admin-plane.sh bootstrap` makes a certificate authority for Keycloak alone, in `.secrets/identity-tls/`. It can sign only for `localhost`, the names that end in `.localhost`, and `127.0.0.1`: all of them are this computer. Core and authority trust that authority and no other, not even those of the operating system.

| Setting | Default | Meaning |
| --- | --- | --- |
| `IDENTIVYR_IDENTITY_PROVIDER_CA_FILE` | `identity_provider_ca.pem` in the directory of the program's secrets | The only authority to trust, one certificate in PEM |
| `IDENTIVYR_IDENTITY_PROVIDER_PLAIN_HTTP` | not set | **Takes the protection away:** `loopback` allows an issuer on HTTP, on this computer only. For tests; the lab does not use it |

**When something is wrong with the certificate, nobody gets in.** The core answers 503 to a token whose key it has to read, and to an action that needs a live session. The authority confirms no decision and starts no sign-in. **Halting and revoking go on working** for whoever is already signed in: they do not ask Keycloak. The log says why, at most once a minute for each reason:

| In the log, after `The identity provider is not trusted:` | What to do |
| --- | --- |
| `its certificate has expired` | Run `bootstrap`: it makes a new one |
| `its certificate is not valid yet` | Look at the clock of both sides |
| `its certificate is for another name` | The issuer's address must have the name in the certificate |
| `its certificate is not from the configured certificate authority` | Another program may be at Keycloak's address. If the authority was changed on purpose, see below |
| `the configured certificate authority has expired, or is not valid yet` | Look at the clock; then make a new authority, see below |
| `its certificate is not acceptable` | It is not a server's certificate, or is too weak |
| `it does not speak TLS as required` | Another program, or an old version of the lab, is at that address |

**Changing the certificate.** `bootstrap` makes another when fewer than 30 days are left, and Keycloak reads the files again within a minute. Nothing has to be restarted. `verify` says how many days are left.

**Changing the certificate authority.** It lasts five years. Core and authority accept exactly one, and read it when they start. Remove `ca.key` and `ca.pem` from `.secrets/identity-tls/` and run `bootstrap`: it makes a new authority and a new certificate, and gives the authority to both programs. Then restart both. From when Keycloak reads the new certificate until they are restarted nobody gets in; halting and revoking go on for whoever is already signed in. Last, put the new authority in the browsers in the place of the old one. `channel_check.py` does it on a lab.

## 4. The browser

The browser does not know the lab's authority and shows a warning at the sign-in. **Do not click through it:** whoever learns to do that also does it in front of a false page. Add `.secrets/identity-tls/ca.pem` to the authorities of the browser, once. It is good only for `localhost`, the names that end in `.localhost`, and `127.0.0.1`.

- Firefox: Settings, Privacy & Security, Certificates, View Certificates, Authorities, Import; "Trust this CA to identify websites".
- Chrome and Edge on Windows: `certutil -user -addstore Root ca.pem`, in PowerShell.
- Chrome on Linux: `certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n identivyr-lab -i ca.pem`.
- macOS: open the file in Keychain Access and trust it for SSL.

The private key `ca.key` stays in `.secrets/`. When you no longer use the lab, remove the authority from the browser.

The console asks the core where to sign in: `GET /api/v1/sign-in`, without a token, answers with the issuer's address and nothing else.

## 5. Upgrade

From a version whose Keycloak answers over HTTP. Accounts, second factors and identifiers stay.

1. If `IDENTIVYR_BIND_ADDRESS` is set to anything but an address of this computer, or `IDENTIVYR_ADMIN_OIDC_ISSUER_URI` begins with `http:`, take them out of your configuration.
2. Copy, as in [the upgrade from v1.0](hardening.md#12-upgrade-from-v10), with the copy of Keycloak too ([§11](hardening.md#11-the-database-of-keycloak)). Stop the programs. Leave the containers running.
3. Take the new version and build the jars and the console. Then:

```bash
infra/admin-plane/admin-plane.sh bootstrap              # keeps the secrets that are there, adds the authority of Keycloak
python3 infra/admin-plane/maintenance.py database-tls   # while the old containers run: gives Keycloak's database its certificate
infra/admin-plane/admin-plane.sh up                     # Keycloak comes back on https://localhost:8180
infra/admin-plane/admin-plane.sh migrate
infra/admin-plane/admin-plane.sh verify
```

4. Add the authority to the browser (§4). Start the programs. Everybody signs in again.

If `up` finds the database of Keycloak without TLS, it stops and names the command to run.

**The way back.** Stop the programs, take the old version with its jars, run its `up`. The old Keycloak answers over HTTP again and the accounts are the same. The database keeps its TLS, which the old Keycloak uses without asking for it.

## 6. Residual risks, not accepted

1. **A false page on a free port.** If the console or the approval pages are not running, another program of the same computer can take their port, and the browser shows it without a warning. A session that is open at Keycloak gives it nothing by itself: Keycloak always asks for the one-time code. **If the person gives the code, even on Keycloak's true page, the false console has a token that the core accepts for some minutes** (`channel_check.py`, ADR-064 §5). It can also imitate the sign-in page and collect a password and a code. Stop the core before you leave the computer to others, and sign in only when you know that the console is running.
2. A process of the same user, or an administrator of the computer, reads what passes on 127.0.0.1 and the keys in `.secrets/`. TLS does not change that.
3. Whoever reads `ca.key` can put a false Keycloak in the place of the real one, for core, authority and the browsers that trust the authority; only for `localhost`, the names that end in `.localhost`, and `127.0.0.1`.
4. A certificate cannot be revoked. If a key was read by others, make a new authority (§3).
5. The console signs in where the core tells it. Whoever controls the core can name a false Keycloak on another address; the console asks for `https` only, which does not stop that. The browser still checks the certificate.

## 7. How to repeat the checks

```bash
python3 -m unittest discover -s infra/admin-plane/tests          # the table against Compose and the default configuration
python3 infra/admin-plane/startup_check.py                       # the table against the open ports
IDV_LAB_PROJECT=identivyr-check python3 infra/admin-plane/channel_check.py     # false servers, new certificate, new authority, false console; deletes the accounts of that lab
```

`IdentityProviderTlsIT` of the core and of the authority do the same with a server made by the test.
