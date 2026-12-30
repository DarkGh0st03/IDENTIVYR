# Limits on requests

How often, and how many at the same time, somebody can ask the core and the approval authority (design record ADR-064). They keep one person, one address or one faulty script from using up what the others need. **Halting and revoking are outside every count.**

They are for the ports of people: 8080 (core and console) and 8083 (approval pages). The ports of the services have certificates and [limits of their own](hardening.md#4-start-stop-and-limits).

## 1. The limits

| Who asks | Core | Authority | Beyond it |
| --- | --- | --- | --- |
| Nobody signed in: from one address | 20 a second, 200 at once | 10 a second, 100 at once | 429 |
| Nobody signed in: all together, at the same time | 50 | 50 | 429 |
| The console's files: all together, at the same time | 50 | | 429 |
| One person who has signed in | 50 a second, 500 at once, 50 at the same time | 10 a second, 100 at once, 50 at the same time, in all their sessions together | 429 |
| One person, what that person may not do | 10 at once, then 1 a minute | not counted apart | 429, and **no row in the ledger**. The first refusals are always recorded. What the person may do goes on |
| **Halt and revoke**, by a person who has signed in | | **No limit on how often.** One runs and one waits, at most 35 seconds, for each person | 429, and the page says that this request was not carried out |
| Beginning a sign-in: `GET /api/v1/sign-in`, the authority's address for it | No limit | No limit | |
| Coming back from Keycloak | | 8 at the same time | 429. Repeat the sign-in |
| Questions about the state (`/actuator/health`) | 10 a second, 50 at once, from one address; 10 at the same time, all together | The same | 429. `liveness` is never refused |
| **All the rest together,** at the same time | 172 | 172 | 429 |
| Reading Keycloak's signing keys | 2 in 10 seconds for the whole program | The same | 503 with `Retry-After`, only for a token whose key is not known yet |
| Open connections from one address | 1,000 | 1,000 | The oldest one that does nothing is closed, and those of people who have signed in last |

**What always has room.** Of the 200 threads, 28 are kept out of "all the rest": 8 for whoever comes back from Keycloak, and 20 for halting, revoking and one request of each person who has nothing else running. So when others have taken everything, somebody can still sign in, open the page, and halt or revoke. `liveness`, `style.css` and the beginning of a sign-in are a few bytes each and are never counted.

"At once" is how many can come together after a quiet time; "a second" is how fast the count fills up again.

- A cookie or a token that somebody invented is worth nothing: it counts for the address.
- Addresses of this computer count as one. So do those of one network of IPv6 (/64).
- After 10,000 addresses or people, the new ones share one count until the old ones are quiet.
- The counts are in memory and a restart empties them. A sign-in at the authority that has begun must then be begun again: the key of its cookie is new.
- The body of a refused request is not waited for. What has already arrived is read and thrown away, for at most 50 ms, so that the answer gets through. Whoever is still sending after that finds the connection closed, perhaps without an answer. Whoever sends slowly holds no thread, or only the places above.
- The numbers of what may run at the same time must fit the threads of the program (`server.tomcat.threads.max`, 200): a tenth is kept as said above, and the rest must hold `strangers-at-once` twice (for the files too) and a fifth of it (for the questions about the state), `returns-at-once` and `person-at-once`. If not, the program does not start.

## 2. The answer

Status 429 with `Retry-After`, in seconds. From the core the body is `{"error":"request-limit"}`, on every route but `sign-in`, which has no limit. A 429 **without** that body is another matter: [too many evaluations at the same time](api-reference.md#administration). From the authority it is a page. Nothing was done in either case: the request can be repeated.

A script waits as long as `Retry-After` says. If it is refused again and again, it asks for too little at a time: use the page size, not more requests.

## 3. Seeing it

- The measure `identivyr_requests_refused_total`, with the reason: `address`, `person`, `not-allowed`, `stop`, `at-once`, `sign-in`, `probe`, `connection`.
- A line in the log at the first refusal, and then at most one a minute, written when the next refusal comes: `Requests refused for being too many since the last such line: address 312, person 4`. So the numbers of a burst that has ended can be missing until then; the measure has them at once. It never says who: no address, name or token.
- Nothing in the ledger, which would otherwise grow with every refused request.

`not-allowed` that grows means that somebody insists on something they may not do: the ledger has the first refusals, with the person. `stop` that grows means that halting takes long: look at the authority's database.

## 4. Changing them

In the configuration, under `identivyr.requests.limits` ([the names](configuration.md#limits-on-requests)). They can be changed and not turned off: a missing or impossible value stops the program at the start.

**With a program in front that speaks TLS** ([when](channels.md#2-what-stays-without-tls-and-why-it-stays-on-one-computer)), every request comes from this computer, so all would share one count. Set `IDENTIVYR_TRUSTED_INTERMEDIARY=127.0.0.1`. Then the last address in `X-Forwarded-For` counts, and that program must add it itself. Without the setting the header is ignored.

**This makes the address worth less.** Any other program of the same computer can then write the address it likes in its requests: it gets a new count each time, or uses up that of somebody else. A person who has signed in is not affected, because people do not count by address.

**Limit the connections in that program too.** The limit on open connections looks at who connects, not at the header: behind that program its 1,000 are for everybody together.

## 5. Personal data

| What | Where | How long |
| --- | --- | --- |
| Addresses, and the identifier of the person, each with a count | Memory of the core and of the authority | Until the count is full again, which takes at most 10 minutes. The next request of the same kind, from a minute after the last cleaning, then removes it. Without any request it stays until the restart |
| The state of a sign-in that has begun: random values and the page asked for, encrypted | A cookie in the person's browser | 10 minutes, or until the sign-in ends |

Nothing of it is written on disk, in the log or in the ledger.

## 6. Residual risks, not accepted

1. **All programs of one computer are one address.** One that asks without end leaves nothing to whoever has not signed in yet. Signing in, halting and revoking go on, and so does everything of people who have signed in. The questions about the state share one count too, except `liveness`.
2. With a trusted intermediary, the other programs of this computer can invent addresses (§4).
3. Whoever keeps coming back from Keycloak with invented answers can take the 8 places. An answer without a sign-in that was begun is refused in milliseconds, so a real sign-in gets through, perhaps at the second try. Whoever begins one and comes back with an invented code makes the authority ask Keycloak, and holds the place as long as that takes. Sessions already open are not affected.
4. Many accounts have many counts. Whoever holds four valid accounts can take all that is not kept: the others are then left with one request at a time. Signing in, halting and revoking go on (`RequestLimitsIT.slowBodiesOfPeople`), until somebody uses about seven accounts at the same time and keeps for each the request and the two stops that are its own.
5. Whoever reads the console's files slowly can take their 50 places. A console that is open goes on, except for a page whose files it has not read yet.
6. The authority keeps no list of the sign-ins that have begun. That each can end only once rests on Keycloak, which accepts a code once (`RequestLimitsIT.aSignInEndsOnce`).
7. The rule on connections uses the inside of Tomcat. It was read and tried for one version; a test fails when the version changes, and then somebody has to look again.

## 7. How to repeat the checks

```bash
IDV_LAB_PROJECT=identivyr-check python3 infra/admin-plane/limits_check.py   # two people work while somebody asks without end; deletes the accounts of that lab
```

`RequestLimitsIT` of the core and of the authority, and `RequestLimitsServerTest`, do each thing by itself with servers made by the tests.
