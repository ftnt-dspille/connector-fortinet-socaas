# connector-fortinet-socaas

FortiSOAR connector for the **FortiGuard SOCaaS (Security Operations Center as a
Service) Portal API**.

SOCaaS analyzes the security events your Fortinet Security Fabric forwards,
triages them, and escalates verified threat notifications. This connector
brings that side of the service into FortiSOAR:

* **Ingest** the SOC alerts the Fortinet SOC team escalates, as FortiSOAR
  alerts, through the Data Ingestion wizard (scheduled pulls keyed on the
  SOCaaS alert UUID); each ingested alert carries the SOC's full detail -
  correlations, indicators and the portal comment thread - in its
  description.
* **Act** on an escalated alert from its Execute menu: **Take Triage** (pulls
  the freshest portal detail and comment thread, opens the triage task
  carrying the SOC's recommendation, acknowledges on the portal) and
  **Update Alert Status** (moves the alert through the SOCaaS closure
  workflow - the verdict mirrors to the portal as a synced comment).
* **Contain** on the customer's own FortiGate: **Respond on FortiGate** blocks
  the alert's indicators where the traffic actually flows - URL hosts into the
  gate's web filter block table, public addresses into a deny-listed address
  group - through an execution agent, and reads the gate's answer back into
  the run before it ends.
* **Stay in sync**: an hourly scheduled sync that walks every **open** SOCaaS
  alert and applies the portal's moves onto it - comments both ways (with
  three-sided loop prevention), portal closures, severity and name drift,
  new indicators into the description for the platform's indicator
  extraction, new portal evidence onto the alert, and asset records for the
  SOC's assets and endpoints.
* **Service requests**: raise, list and track service requests with the
  SOCaaS team, and download the SOC reports.
* **MSSP**: scope alerts, service requests and reports to one client, list
  clients, and submit client onboarding requests.

![The SOCaaS integration end to end: ingestion keeps the records true to the portal, the use-case playbooks act on them, containment reaches the customer's gate](docs/images/solution-overview.svg)

## Authentication

The connector uses the FortiCloud IAM flow, the same one the FortiFlex
connector uses:

1. In FortiCloud, create an API user under **Services > IAM** with a
   permission profile that includes SOCaaS, and download its credentials ZIP.
2. The connector exchanges the API ID + password + client id (`socaas`) for
   an OAuth bearer token at `customerapiauth.fortinet.com`, caches the token
   in the connector configuration, and refreshes it with the refresh token.
3. Every SOCaaS call carries `Authorization: Bearer <token>`.

Full setup with screenshots: [docs/setup.md](docs/setup.md).

## Configuration parameters

| Parameter | Meaning |
| --- | --- |
| API Server URL | The SOCaaS Portal API base (default `https://socaas.mss.fortinet.com`) |
| API User | The FortiCloud API user ID (the credentials ZIP's API ID) |
| Password | The API user's password (from the same credentials ZIP) |
| Client ID | The FortiCloud service id sent as the OAuth client_id (default `socaas`) |
| Verify SSL | Verify the server certificate (default on) |

## Operations

| Operation | What it does |
| --- | --- |
| Get Alert List | Escalated alerts, windowed by creation date, optionally scoped to one MSSP client |
| Get Alert Details | One alert with its correlations and attachments |
| Update Alert Status | Move an alert through the SOCaaS closure workflow, with closure notes |
| Get Comment List / Create Comment | Read and join the SOCaaS-side conversation |
| Download File | An alert attachment or a SOC report, base64 encoded |
| Download Files | Several alert attachments in one call, one outcome per uuid (`ok` + file bytes, or `ok: false` + the portal's error text) |
| Get Service Request List / Create Service Request / Get Service Request Details | Service requests with the SOCaaS team |
| Get Report List | The SOC reports available for download |
| Get Client List / Get Onboarding Info / Create Onboarding Request | MSSP client management |

## Playbooks

Eight ship in `playbooks/playbooks.json` - three the analyst runs from an
ingested SOCaaS alert's Execute menu, five that make up the Data Ingestion
wizard collection (described in [Data ingestion](#data-ingestion)):

| Playbook | Collection | What it does |
| --- | --- | --- |
| SOCaaS - Take Triage | use-case | pulls the freshest portal detail and thread, opens the triage task with the SOC's recommendation, acknowledges on the portal |
| SOCaaS - Update Alert Status | use-case | pushes the triage verdict through the SOCaaS closure workflow - mirrors to the portal as a synced comment |
| SOCaaS - Respond on FortiGate | use-case | blocks the correlated indicators on the FortiGate that saw the events, through an execution agent |
| Init Macros · Fetch · Enrich · Ingest | ingestion | the wizard chain: watermark fetch, per-alert enrichment, create-only upsert on `sourceId` |
| Sync | ingestion | scheduled hourly; applies the portal's moves onto every open alert (comments both ways, closures, drift, new indicators, new evidence, assets) |

## Data ingestion

`playbooks/ingestion.yaml` (generated by `playbooks/ingestion_spec.py` from
`fsr_playbooks.ingestion_template`) is the Data Ingestion wizard collection:
Init Macros, Fetch (the connector's Get Alert List over the watermark window),
Enrich (per alert: the current SOCaaS detail and comment thread), Ingest
(upsert into the `alerts` module on `sourceId`, the SOCaaS alert UUID) and
Sync (the scheduled half: walks every **open** alert Ingest created, pulls
the portal thread and detail, and applies the delta onto the records -
comments both ways, portal closures, severity/name drift, new indicators
into the description, new evidence files, asset records). Severity, status,
SLA, escalation path, affected endpoint and the SOCaaS analysis
recommendation are mapped, the enriched portal state is merged onto each
record before the write (it shows up in the alert's description), and the
FortiSOAR state is create-only, so local triage is never reset.

![The five-playbook ingestion chain: Init Macros, Fetch, Enrich, Ingest, and the scheduled Sync](docs/images/ingestion-chain.svg)

Design fact worth knowing before you build on it: the SOCaaS alert list
endpoint filters on **created_date only**, and an alert's creation date never
changes. A status change on the SOCaaS side does **not** re-enter the
ingestion window, so ingestion is create-only by design; the Enrich step and
the Sync playbook carry SOCaaS-side state forward instead (see
`release_notes.md`).

## Containment on the customer's FortiGate

**SOCaaS - Respond on FortiGate** closes the gap between knowing and
containing. On an escalated alert it pulls the current SOCaaS detail, collects
the indicators the SOC correlated onto the alert, works out which FortiGate
saw the events - the alert's SOCaaS assets name the device - and blocks them
on that gate through an execution agent, synchronously: the run carries the
gate's answer back before it ends.

![How a response reaches the customer's gate](docs/images/respond-architecture.svg)

Two design points carry the value:

* **One playbook, many gates.** The gate is not a setting in the playbook. It
  is read from the alert (the SOCaaS asset the SOC detected the event on) and
  resolved to the fortigatev2 connector configuration named after that device.
  Onboard a new customer's gate and the same action covers it; an alert for a
  device with no configuration ends with a note that names the device and its
  serial, never a half-applied block.
* **Internal space is never touched.** Addresses that are RFC1918, loopback,
  link-local or multicast are collected and reported in the run receipt,
  never blocked - and public *source* addresses are reported, not blocked,
  because a source IP is often the victim's address. The receipt on the alert
  states what was newly blocked, what was already blocked, and what was
  deliberately skipped.

What the block does on the gate: URL hosts go into the web filter's URL
filter table (block entries), public IP addresses become members of the
address group `FSR_Blocked_IPs`, which a top-of-list deny policy
(`FSR_Deny_Blocked_IPs`) enforces. The onboarding runbook - the connector
configuration, the agent binding, and the **SOCaaS - Onboard FortiGate** playbook that
puts the objects on the gate - is in
[docs/setup.md](docs/setup.md#contain-on-the-customers-fortigate-respond-on-fortigate).

## Rate limits

SOCaaS limits every source IP to 100 GET/minute, 1000 GET/hour, 5 POST/minute
and 60 POST/hour. Keep the ingestion schedule at 15 minutes or slower, and
avoid playbook loops that hammer the write operations. The connector surfaces
a rate-limit response as a clear error naming the limits.

## Development

```sh
make setup          # venv with the test deps
make test           # offline suite against a loopback SOCaaS fake
make playbooks      # regenerate ingestion.yaml + compile playbooks.json
make mocks          # regenerate fixtures/mocks from the loopback fake
make pack           # dist/fortinet-socaas-<version>.tgz
```

Live work against a box (pyfsr instance alias, credentials in an envrun file):

```sh
make probe LIVE_ENV=.env.socaas                # read-only API probe (no box needed)
make deploy INSTANCE=<alias>                   # install the tgz
make configure INSTANCE=<alias> LIVE_ENV=.env.socaas
make healthcheck INSTANCE=<alias>
make smoke INSTANCE=<alias> LIVE_ENV=.env.socaas
make ingestion-setup INSTANCE=<alias>          # wizard clone, schedule disabled
make ingestion INSTANCE=<alias>                # C1/C2/C4 live proof
```

Copy `.env.example` to `.env.socaas` for the credentials; it is gitignored.

## Test environment

The offline tests run every operation through the connector's own `requests`
path against `tests/fake_socaas.py`, a stateful loopback fake of the SOCaaS
API (envelope, wrapped POST bodies, created-date window, error codes, rate
limit). Nothing in the offline suite touches the real service.

For live work you need: a FortiSOAR box registered in pyfsr, a SOCaaS
subscription with a FortiCloud API user, and at least one escalated alert in
the window you ingest.
