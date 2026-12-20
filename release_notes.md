# Release notes for Fortinet FortiGuard SOCaaS connector

## version 1.1.21

- Ingestion first-run backfill raised from 7 to 30 days. When the last-pull-time watermark is missing (a fresh install), the Fetch playbook now reads back 30 days of SOCaaS alerts instead of 7, so a tenant's existing escalations arrive in the first run. The default is still configurable in the Fetch playbook's Configuration step (Initial Backfill (Days)); scheduled runs are unaffected - they read from the watermark as before.
- make setup also installs jinja2 and markupsafe, which tests/test_sync_diff.py imports; a clean checkout's make test otherwise failed at collection.

## version 1.1.20

- New operation **Get Sync Data** (`get_sync_data`): reads the detail and the comment thread of many alerts in one call, paced under the portal GET limit and stopped at a time budget. The Sync playbook now makes this one call for the open alerts instead of one detail call and one thread call per alert, so a run no longer queues hundreds of agent round trips (runs sat in awaiting on a busy tenant). An alert whose thread was not read is skipped, never pushed against an empty thread. New Sync knob `max_alerts_per_run` (100).

## version 1.1.17

- **Sync no longer re-pushes comments.** The looped portal reads came back in no guaranteed order, so Sync could compare an alert's comments with another alert's thread and push the whole local thread again. Sync now matches threads and details to their alert by id. `get_comment_list` stamps `alert_uuid` on every comment it returns; Sync skips an alert whose thread carries no such id (an older connector) instead of guessing.
- New playbook **SOCaaS - Push Comment** (off by default): sends an analyst's comment to the portal as soon as it is saved. It skips comments written by playbooks, comments carrying either sync marker, alerts that did not come from SOCaaS and text already on the portal, stops at four comments a minute per alert, and reads the portal back to confirm.

## version 1.1.16

- New optional configuration field **Auth Base URL (override)**: sends the token request to a mock or proxy instead of the FortiCloud token service. Empty keeps the production address.

## version 1.1.14

- New playbook **SOCaaS - Onboard FortiGate**: puts the address group `FSR_Blocked_IPs`, the deny policy `FSR_Deny_Blocked_IPs` and the URL filter table on a gate through its fortigatev2 configuration, creating only what is missing. It replaces the manual gate steps.
- tools/setup_gate.py creates the gate's fortigatev2 configuration from environment variables without printing the key; tools/onboard_gate.py is the same onboarding as a command-line tool.

## version 1.1.13

- One playbook collection for the whole pack, "Sample - Fortinet FortiGuard SOCaaS - Ingestion and Use Cases": the four ingestion playbooks first, then the three "SOCaaS - " use cases. It replaces the two collections "Sample - ... Ingestion - 1.1.0" and "SOC Use Cases - ...". The Data Ingestion wizard still finds its templates there.

## version 1.1.12

- The use-case and ingestion playbooks carry their operation titles, so the designer no longer shows "undefined" on connector steps. The build now stops when a connector step compiles without a title.

## version 1.1.11

- tools/setup_config.py also rebinds the Data Ingestion Fetch and Sync steps whose configuration is empty or no longer exists.

## version 1.1.10

- A configuration with no cached token (every save clears it) now gets a token on the first action instead of failing with "Unauthorized".
- Take Triage is active, so it shows in the alert Execute menu.
- tools/setup_config.py binds the use-case playbooks to an agent-bound configuration.

## version 1.1.7

* New operation Get Alert Records (get_alert_records): the Data Ingestion Fetch reads it. It
  lists the window and returns every alert with its FortiSOAR fields already prepared. Up to
  enrich_limit alerts (default 150) also get their detail and comment thread read, paced under the
  SOCaaS 100 GET/minute limit; the rest are written from their list values. A rate-limit answer
  stops the enrichment for the run and is reported, never fails the window.
* Alert description is an HTML card in the FortiNDR Cloud style: summary and recommendation first,
  sized to FortiSOC's ~400-character clip, then the device, the correlations, the indicators and the
  portal comment thread.
* Field mapping (SOCaaS -> FortiSOC): id -> ticketID; type -> type (AlertType picklist, unknown types
  Other / Unknown) and category (raw SOCaaS text); status -> status (Closed or Open) and closureReason
  (Resolved, False Positive, Duplicate); closure_notes -> closureNotes; modified_date -> resolveddate on
  closed alerts; sla -> respSlaStatus; escalation_path -> escalationReason; client_name -> subSource;
  fc_account_id -> instanceID; created_date -> alertDetectionDate; detected_date -> firstSeen;
  affected_endpoint, device block -> hostName, hostIP, reportingDeviceName, reportingDeviceIP,
  deviceSerialNo, monitoredDeviceType; attachments -> attachmentNames.
* Status and the closure fields are create-only, as before for triage, so a re-read never resets an
  analyst's status. Fixes the status bug: closed SOCaaS alerts were written Open.
* The separate Enrich playbook is gone (its per-alert reads moved into the op). Sync is unchanged.

## version 1.1.5

* Declare pydantic in requirements.txt. On a FortiSOC tenant the health check
  failed with "No module named pydantic" because the typed models import it;
  the install now pulls it in.
* Setup guide: what to do when the platform cannot reach FortiCloud (install the
  connector on an agent and bind the configuration to it).

## version 1.1.4

The use-case playbooks and the ingestion chain change how you work a SOCaaS
escalation: the portal's detail now arrives with the alert, and the playbooks
act on alerts instead of just reading them.

**New operation: Download Files.** One batched call for several alert
attachments, answering one outcome per file portal UUID - `ok: true` with the
file bytes, `ok: false` with the portal's error text. Built for the Sync
playbook: the platform's loop steps collapse a partially-failed result into a
single error object (live-verified on 8.0.1), which would lose the successful
downloads, so the batching happens inside the connector where each file can
succeed or fail on its own. The `files` parameter accepts a list, a JSON list
as text (what the playbook engine renders a list param into), or
`{portal_uuid}` objects.

**Ingestion enrichment (new).** The ingestion chain grew an Enrich playbook:
after Fetch maps each alert, it pulls that alert's current SOCaaS detail and
comment thread and merges them onto the record before the write. The alert's
description becomes the detail view - detection and escalation dates,
correlation counts (events, indicators, assets, endpoints, attachments), the
first indicators with their types, and the SOCaaS comment thread with author
and timestamp per comment - and the raw portal detail stays on the record in
`sourcedata`. Every enrichment read degrades gracefully: a portal hiccup
ingests the alert with the base mapping instead of failing the window.

**New use-case playbook: SOCaaS - Take Triage.** Runs from an ingested
SOCaaS alert's Execute menu. Pulls the current portal detail and comment
thread, creates the triage task carrying the SOC's recommendation,
correlations and thread, links it to the alert (priority follows SOCaaS
severity), and acknowledges the escalation on the portal.

**New ingestion playbook: > Fortinet FortiGuard SOCaaS > Sync (scheduled).**
The scheduled half of ingestion, and the consolidation of the data movement
that used to be three separate use-case playbooks. Point an hourly schedule
at it and it walks every **open** SOCaaS alert, pulls the portal thread and
detail, and applies whatever moved onto the records:

* portal comments land on the alert with an attribution line, and analyst
  comments written in FortiSOAR are pushed to the portal led by a *From
  FortiSOAR* attribution - loop prevention is three-sided (pushed-attribution
  skip, attribution-line skip, content match against the portal thread), so
  the feed never duplicates itself;
* the portal closing an alert closes the FortiSOAR alert (the portal owns
  the escalation lifecycle), independently of the drift note;
* severity and name drift update the record, normalized through the
  picklists;
* new SOCaaS indicators are appended to the alert's description, where the
  platform's indicator-extraction automation creates the indicator records -
  extraction stays the platform's job, not the connector's;
* new portal attachments are downloaded, stored and linked, up to 10 files
  per run, with failed downloads retrying on the next run;
* SOCaaS assets and endpoints become FortiSOAR asset records
  (find-or-create on name) linked to the alert when the alerts module has
  the `assets` relationship.

Every non-comment change dedups off the alert's `sourcedata` snapshot, so a
re-run is a no-op until the portal moves again. Downloads are one batched
**Download Files** call per run (the platform's loop steps collapse a
partially-failed result into a single error object, losing the successful
downloads - live-verified on 8.0.1 - so the connector answers per-file
outcomes instead). A file the portal keeps refusing retires after 3 attempts
and is named in every run summary; a connector outage never counts against
the cap.

**Use-case playbooks: three, not six.** Extract Indicators, Fetch Evidence
and Sync from Portal do not ship as separate playbooks in this version -
their machinery is the Sync playbook's, on a schedule instead of on demand.
The use-case collection keeps the analyst decisions: Take Triage, Update
Alert Status and Respond on FortiGate.

**Removed use-case playbook: SOCaaS - Get Alert Details and Comments.** Its
job is split between the ingestion Enrich step (detail and thread on every
ingested alert, automatically) and Take Triage (fresh detail on demand).
Existing installs keep the old playbook until they import this version's
collection.

## version 1.0.0

Initial release of the Fortinet FortiGuard SOCaaS connector.

The connector talks to the SOCaaS Portal API (FortiAPI, Cloud Platforms >
SOCaaS) with a FortiCloud API user and the OAuth bearer token flow.

Included automated operations:

* Get Alert List: the SOC alerts the Fortinet SOC team escalated, windowed by
  creation date, optionally scoped to one MSSP client.
* Get Alert Details: one alert with its correlated events, indicators, assets,
  endpoints, event users, forensic analysis and attachments.
* Update Alert Status: move an alert through the SOCaaS closure workflow
  (inprogress, confirmed, closed(duplicate), closed(falsepositive),
  closed(riskaccepted), closed(resolved)) with optional closure notes.
* Get Comment List and Create Comment: read and join the conversation the
  Fortinet SOC team sees in the SOCaaS portal, on alerts and service requests.
* Download File: fetch an alert attachment or a SOC report by its portal UUID,
  base64 encoded.
* Get Service Request List, Create Service Request, Get Service Request
  Details: raise and track service requests with the SOCaaS team.
* Get Report List: the SOC reports available for download.
* Get Client List, Get Onboarding Info, Create Onboarding Request: MSSP
  client management.

Data ingestion (the Data Ingestion wizard):

* FortiGuard SOCaaS Ingestion collection: pulls escalated alerts on a schedule
  and upserts them into the FortiSOAR alerts module keyed on the SOCaaS alert
  UUID, with the severity, status, SLA and escalation path mapped, and the
  analysis recommendation, affected endpoint and client in the description.

### Known limitations

* The SOCaaS API rate limits every source IP to 100 GET/minute, 1000
  GET/hour, 5 POST/minute and 60 POST/hour. Keep ingestion schedules at 15
  minutes or slower and avoid playbook loops that hammer the write
  operations.
* The alert list endpoint filters on the alert creation date only, and the
  creation date never changes. A status change on the SOCaaS side does not
  move an alert back into the ingestion window; ingestion is create-only, and
  the connector operations carry the status back on demand.
