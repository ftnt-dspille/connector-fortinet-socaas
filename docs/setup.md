# Setting up the Fortinet FortiGuard SOCaaS connector

This guide walks through the full setup on a FortiSOAR 8.0.1 appliance: install,
configure, verify, schedule the data ingestion, and use the sample use-case
playbooks. The FortiSOAR screenshots are from a live appliance with the
connector installed and configured; the FortiCloud screenshots are from the IAM
area of the FortiCloud portal.

## From nothing to working

This is the one-page path. Each step names the item the **SOCaaS Control
Panel** dashboard shows for it (its Readiness tab), so you can tick things off
there as you go. Steps 1 to 3 set up the connector, steps 4 and 5 give access and bring
alerts in, steps 6 and 7 act on them, and step 8 is optional.

1. **Install the connector and create the FortiCloud API user.** Follow the
   sections below. Install from Content Hub, then create the permission profile
   and the API user in the FortiCloud IAM area.
2. **Create the connector configuration.** Configure the connection in the
   section below and run the health check. On the Control Panel, the connector
   checks are *fortinet-socaas: has a configuration*, *one configuration is the
   default* and *healthcheck passes*. All three must pass before anything else
   works. A failed health check is almost always the API user or its profile.
3. **Confirm the portal side.** On the portal, check that the API user has the
   SOCaaS profile from step 1. Then tick the Readiness check
   **The portal API user has the SOCaaS API profile**.
4. **Give the analysts their permissions.** On the Readiness tab, the Analyst
   role checks are **Analyst can read, update and execute alerts** and
   **Analyst can create tasks**. Under **Users > Roles > Analyst**, tick the
   permissions each check names. Take Triage, Update Alert Status and Respond
   run as the analyst who starts them, so these must be ticked before they work.
5. **Turn on the ingestion schedule.** The ingestion schedule is created off.
   Open the Data Ingestion screen, switch the SOCaaS schedule on, then tick
   **The SOCaaS ingestion schedule is on**. It runs on its own cadence after
   that.
6. **Watch the first pull.** The check **SOCaaS alerts have reached FortiSOC**
   turns green once the first pull has created an alert. The **Ingest and sync SOCaaS alerts** card on the Overview tab shows the alert count and the open
   count. The Runs tab lists each pull, and the newest run's time is the last
   pull. A failed step names itself there.
7. **Use the alerts.** On an ingested alert, choose **SOCaaS - Take Triage** from
   its Execute menu. It opens a triage task and acknowledges the escalation on the
   portal. To send a verdict back, use **SOCaaS - Update Alert Status** on the
   Actions tab, with the portal UUID, the new status and a closing note. Each
   run's result is on the Runs tab.
8. **Respond on FortiGate, only when you want it.** It is off by default, because
   it changes a real gate. To turn it on:
   - Switch on the **Respond on FortiGate (block URLs and public IPs)** card.
     It turns on the ingestion it needs.
   - On the Settings tab, set the three values in the table below.
   - Name each FortiGate's fortigatev2 configuration after the hostname SOCaaS
     shows for it, and make sure an agent reaches that gate. Then tick the check
     **Each gate has a fortigatev2 configuration named after its hostname**.
   - Run **SOCaaS - Onboard FortiGate** once per gate from the Actions tab (or
     **Fix** on its check). It adds the objects Respond needs, and running it
     again changes nothing. Then tick the check **Each gate is onboarded (its block objects exist)**.
   - Tick **Respond is tested on documentation addresses only** and test with the
     documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) first.
   - Respond then runs from an alert's Execute menu. Each run leaves a note on
     the alert saying what it blocked on which gate, and what it skipped.

### The three settings

| Setting | Default | What it does |
| --- | --- | --- |
| Web filter profile on the gate | `default` | The profile Block URL attaches its URL table to. Use the profile your gate's firewall policies apply to web traffic. |
| LAN-side interface on the gate | `port1` | The interface the deny policy matches traffic from, the side your users are on. |
| Most addresses one Respond run blocks | `50` | The cap per run for URL hosts and for public IPs. Anything above the cap is reported on the alert, not blocked. |

Addresses inside private ranges are never blocked, and that is not a setting.
Respond is always started by an analyst: there is no automatic response in this
version.

### How you know it works

* **Readiness** (the dashboard's first tab) lists every check with its reason.
  A red check says what to do. Ticks you make are saved with who and when.
* **Overview** shows each use case's counts and its steps, with the tab to open.
* **Runs** lists every run, filters by status and playbook, and shows the failed
  step and its error. Use it for the last pull, Take Triage, Update Alert Status
  and every block.
* **Records** lists the alerts each run created or changed.
* **Settings** saves and reads back each value. **History** shows who changed
  what.

## Before you start

* A SOCaaS subscription, with at least one Fortinet Security Fabric device
  registered to it.
* A FortiCloud account whose subscription includes SOCaaS. The connector
  authenticates as a FortiCloud API user created in that account; the next
  section walks through it.
* FortiSOAR 8.0.0 or later, with a user role that can install connectors and
  run the Data Ingestion wizard.

## Create the FortiCloud API user

The connector signs in to FortiCloud's OAuth endpoint as an API user, not as
your web login. Create the user in the IAM area of the FortiCloud portal
(`support.fortinet.com`, sign in, then **Services > IAM**).

First the permission profile, which defines what the API user may touch:

1. Go to **Permission Profiles** and click **Add New**. Give the profile a
   name and a description, and leave the type on **Local** so the profile is
   scoped to this account:

   ![New permission profile with its basic info filled in](images/forticloud-profile-details.png)

2. Click **Add Portal**, tick **SOCaaS** in the picker (it sits at the bottom
   of the alphabetical list), and click **Add**:

   ![The portal picker with the SOCaaS entry at the bottom of the list](images/forticloud-profile-picker.png)

3. Back on the form, the SOCaaS card lists the portal's resources. Set each
   of them (Alerts, Assets, Audit Logs, Dashboards, Forensic Analysis, MFAZ,
   Onboarding, Reports, Service Requests, Settings) to read-write, then click
   **Submit**:

   ![The SOCaaS card with its resources granted](images/forticloud-profile-grant.png)

4. The profile now shows up in the Permission Profiles list:

   ![The saved profile in the Permission Profiles list](images/forticloud-profile-saved.png)

Then the API user itself:

5. Go to **Users** and click **Add API User**. Fill in an email address and a
   description, leave the permission scope on **My Assets**, and pick the
   profile you just created:

   ![The Add API User form with the SOCaaS profile selected](images/forticloud-api-user-form.png)

6. Save the user and open it. The user's page shows the assigned profile and
   the **Download Credentials** button:

   ![The API user's page with the Download Credentials button](images/forticloud-api-user-added.png)

7. Click **Download Credentials**. The security check asks for a password
   that protects the credentials ZIP:

   ![The security check for the credentials ZIP password](images/forticloud-security-check.png)

8. Unzip the file. It carries the three values the connector configuration
   needs: `apiId`, `password`, and `clientId` (`socaas`):

   ![The unzipped API credential file](images/forticloud-credentials.png)

Downloading the credentials again resets the API user's password every time,
so store the ZIP somewhere safe. If you lose it, download a fresh one and
update the connector configuration's password field with the new value.

## Install the connector

Import `dist/fortinet-socaas-<version>.tgz` (built with `make pack`) through
**Content Hub > Custom Connectors**, or deploy it with the `fortisoar` CLI.
After the install, the connector shows up in Content Hub with its 13 operations
and a sample collection that carries the data-ingestion playbooks:

![Fortinet FortiGuard SOCaaS in Content Hub](images/connector-card.png)

## Configure the connection

Open the connector in Content Hub, stay on the **Configurations** tab and click
**Add New Configuration**. Fill in:

| Field | Value |
| --- | --- |
| Configuration Name | Anything you like, for example `SOCaaS` |
| API Server URL | `https://socaas.mss.fortinet.com` (the default) |
| API User | The API ID from the FortiCloud credentials ZIP |
| Password | The API user's password. The field is write-only: leaving it unchanged on a later edit keeps the stored value |
| Client ID | The FortiCloud service id sent as the OAuth `client_id`. Leave the default `socaas` |
| Verify SSL | On, unless your proxy terminates TLS with a private CA |

Save, then click the health check button. A working configuration reports
**HEALTH CHECK: AVAILABLE**, which means the OAuth token exchange against
FortiCloud and a first SOCaaS call both succeeded:

![Configuration with the health check badge](images/connector-configuration.png)

The connector caches the OAuth bearer token in the configuration and refreshes
it with the refresh token, so no scheduled job is needed to keep the session
alive.

## Ingest the SOC alerts

The connector ships a sample collection (playbooks tagged for data ingestion)
that the Data Ingestion wizard picks up. Start it from the connector's
Configurations tab (**Configure Data Ingestion**), or from **Automation >
Data Ingestion**: expand the Fortinet FortiGuard SOCaaS row and click
**Configure Ingestion**:

![The connector's row on the Data Ingestion page](images/data-ingestion.png)

The wizard opens on its Start screen. Choose **Let's start by fetching some
data**. The Fetch Data step shows what every pull will use: the saved
configuration, the optional MSSP client scope, the fetch date range for the
preview, and the record cap:

![The wizard's Fetch Data step](images/wizard-fetch.png)

Clicking **Fetch Data** runs the Fetch playbook in preview mode and lands on
Field Mapping, where the wizard shows how each SOCaaS field lands in the
`alerts` module: the name, the status expression that maps the SOCaaS closure
workflow onto the FortiSOAR status picklist, severity, type, SLA and the rest:

![The wizard's Field Mapping step](images/wizard-mapping.png)

**Save Mapping & Continue** moves to Scheduling. Set the ingestion frequency
(15 minutes or slower; SOCaaS rate limits GETs at 100 per minute). The wizard
creates the schedule **disabled**: review the settings summary, finish the
wizard, then enable the schedule from the connector's row on the Data
Ingestion page once you are happy with the mapping:

![The wizard's Scheduling step](images/wizard-scheduling.png)

What the wizard leaves behind, end to end:

1. A five-playbook chain scoped to your configuration: Fetch (the connector's
   Get Alert List over a time window), Enrich (per alert: the current SOCaaS
   detail and comment thread), Ingest (upsert into the `alerts` module), the
   orchestration between them, and **Sync** - the scheduled half that keeps
   every open alert current between wizard runs (see
   [Keep the open alerts current](#keep-the-open-alerts-current-sync-scheduled-hourly)).
2. The first run backfills **30 days** of alerts (configurable in the Fetch
   playbook's Configuration step). After that, every run reads from the
   last-pull-time watermark, minus a 5 minute overlap, so nothing is missed
   between runs.
3. Ingest upserts keyed on `sourceId` (the SOCaaS alert UUID), so re-runs
   never duplicate. It is create-only by design: SOCaaS windows alerts on
   their creation date, which never changes, so a status change on the SOCaaS
   side does not re-enter the ingestion window. The Enrich step and the
   Sync playbook carry SOCaaS-side state forward instead.
4. **Client UUID (MSSP only)**: leave empty to ingest every alert the account
   can see (the account-level list covers all MSSP clients), or set it to one
   client's UUID from the Get Client List operation to scope ingestion.

![The five-playbook ingestion chain: Init Macros, Fetch, Enrich, Ingest, and the scheduled Sync](images/ingestion-chain.svg)

## Check what landed

Filter the alerts grid on **Source = Fortinet FortiGuard SOCaaS**:

![SOCaaS alerts in the alerts grid](images/alerts-list.png)

Each alert carries the SOCaaS vocabulary: severity and status resolve to the
FortiSOAR picklists, the name, type, description and escalation path come from
the SOCaaS portal, and **Alert UUID** (`sourceId`) holds the SOCaaS alert UUID
that the playbooks key on:

![One SOCaaS alert's detail](images/alert-detail.png)

The description is the alert's detail view: the SOCaaS-side summary (type,
SLA, status, the escalation path and the analysis recommendation) followed by
what the Enrich step pulled from the portal at ingest time - detection and
escalation dates, the correlation counts (events, indicators, assets,
endpoints, attachments), the first indicators with their types, and the
SOCaaS comment thread with author and timestamp per comment. The escalation
path value is masked in this screenshot. The raw portal detail also stays on
the alert in its `sourcedata` field, and every use-case playbook re-pulls the
current portal state when it runs, so the description is the ingest-time
snapshot, never a stale copy.

## Use-case playbooks

The connector installs one playbook collection, **Sample - Fortinet
FortiGuard SOCaaS - Ingestion and Use Cases**. Its first four playbooks are the
ingestion chain; the last three, named **SOCaaS - ...**, are the decisions and
actions an analyst takes on a SOCaaS escalation, including containment on the
customer's FortiGate:

![The SOCaaS collection](images/use-case-playbooks.png)

Take Triage and Update Alert Status ship **active**. Respond on FortiGate and
SOCaaS - Onboard FortiGate ship **inactive**: the Respond on FortiGate card on
the Control Panel switches both on (step 8 above), so nothing can block on a
gate before you choose to. Update Alert Status needs analyst input, so it runs
from its Actions entry. (The collection shipped six playbooks before
1.0.1: indicator extraction, evidence download and the portal comment feed
moved into the ingestion collection's Sync playbook, which runs them on a
schedule instead of on demand.)

### Act on an alert: Take Triage

This one is record-driven: it runs on an ingested SOCaaS alert and reads the
SOCaaS alert UUID from that alert's `sourceId` field, so there is nothing to
type. Open the alert, click **Execute**, and pick **SOCaaS - Take Triage**:

* **SOCaaS - Take Triage** pulls the current SOCaaS alert detail and comment
  thread (fresher than the ingest-time snapshot in the description), creates
  the triage task that carries the SOC's recommendation, the correlation
  counts and the portal thread, links it to the alert (priority follows the
  SOCaaS severity), and acknowledges the escalation on the portal so the SOC
  team sees FortiSOAR picked it up. One run sends one SOCaaS POST.

Indicators and evidence no longer need a manual action: the scheduled Sync
playbook keeps every open alert current (see
[Keep the open alerts current](#keep-the-open-alerts-current-sync-scheduled-hourly)) -
new SOCaaS indicators land in the alert's description where the platform's
indicator-extraction automation turns them into indicator records, and new
portal attachments are downloaded and filed on the alert automatically. To
force a refresh of one alert right now, run Take Triage (it re-pulls the
current detail) or wait for the next Sync run.

On any other alert (no `sourceId`) the run ends with a note instead of a
connector error. When a run finishes, the alert's **Playbook Logs** panel
shows the FINISHED run with every step green:

![A finished run, opened from the playbook's Execution History](images/use-case-run.png)

### Contain on the customer's FortiGate (Respond on FortiGate)

Blocking an indicator in FortiSOAR stops FortiSOAR. **SOCaaS - Respond on
FortiGate** stops the traffic: it is record-driven like the three actions
above, and it blocks the alert's indicators on the FortiGate the events were
detected on - through an execution agent, because a SOC serving many customers
cannot (and should not) reach every customer firewall directly.

![How a response reaches the customer's gate](images/respond-architecture.svg)

The playbook pulls the current alert detail (the ingest-time snapshot can be
hours old), collects URL hosts and public IP addresses from the correlated
events, and resolves the gate: the alert's SOCaaS assets name the device, and
the fortigatev2 connector configuration named after that device carries the
block. URL hosts go into the gate's web filter block table; public IP
addresses go into the address group `FSR_Blocked_IPs`, enforced by a
top-of-list deny policy. The run ends only after reading the gate's answer
back - which URLs were newly blocked, which were already blocked:

![The Respond run, with the gate's answer in the logs](images/respond-run.png)

Internal space is never touched: RFC1918, loopback, link-local and multicast
addresses are reported in the receipt as skipped, never blocked (a public
*source* IP is reported too - it is often the victim's address, and blocking
it would cut a legitimate user). The receipt is a note on the alert, and one
comment led by a *From FortiSOAR* attribution goes to the portal, so the SOC
team sees the containment next to their alert - the same attribution the
Sync playbook skips, so the comment feed never mirrors it
back.

![The containment receipt on the alert](images/respond-receipt.png)

An alert whose device has no fortigatev2 configuration fails safe: the run
ends with a note naming the device and its serial, and nothing is blocked.

#### Onboarding a gate

One playbook covers every gate; onboarding a gate is wiring, not coding:

1. **On FortiSOAR**: a fortigatev2 connector configuration named exactly after
   the device's SOCaaS hostname, bound to an execution agent that can reach
   that gate, with the gate's API address and key, and the web filter block
   profile in the configuration's URL block policy field.
2. **On the gate**: run **SOCaaS - Onboard FortiGate** from the playbook's own
   **Execute** with the configuration name from step 1 (it takes `gate`, and
   optionally `profile`, default `default`, and `srcintf`, default `port1`). It
   creates the address group `FSR_Blocked_IPs` (with a documentation-range
   placeholder so the group is never empty), the deny policy
   `FSR_Deny_Blocked_IPs` enforcing the group above the other policies, and the
   URL filter table the web filter profile uses. Each object is read first and
   created only when missing, so running it again changes nothing. The key
   needs write access to firewall address, policy and web filter objects.

From then on the same action responds on that gate.

### Push a triage verdict back to SOCaaS (Update Alert Status)

This playbook needs analyst input, so it runs from the playbook's own
**Execute** (it does not appear in a record's Execute menu, because FortiSOAR
hides playbooks that prompt for input from that menu). In **Playbooks**, open
the SOCaaS collection, select **SOCaaS - Update Alert Status** and click
**Execute** with:

* **source_id**: the alert's SOCaaS UUID (the alert's `sourceId` field).
* **status**: a value from the SOCaaS closure workflow: `inprogress`,
  `confirmed`, `closed(duplicate)`, `closed(falsepositive)`,
  `closed(riskaccepted)` or `closed(resolved)`.
* **closure_notes**: why you closed it.

The playbook moves the alert through the SOCaaS workflow and leaves a comment
the Fortinet SOC team reads next to the alert in the portal.

### Keep the open alerts current: Sync (scheduled, hourly)

**Sync** (`> Fortinet FortiGuard SOCaaS > Sync`, in the ingestion collection)
is the scheduled half of ingestion. The wizard's schedule creates alerts;
Sync keeps the ones already here current. Once an hour (the documented
interval), it walks every **open** SOCaaS alert, pulls the portal thread and
detail for each (the same two GETs the Enrich step makes), and applies
whatever moved:

* **Portal to FortiSOAR**: new portal comments land as comments on the
  alert, each with an attribution line (*Synced from SOCaaS · user ·
  timestamp*). A SOCaaS status change since the last look lands as a note
  comment too.
* **Portal closures close the alert**: when the SOCaaS side closes an alert
  (for example *Closed (False Positive)*), the FortiSOAR alert's status
  moves to Closed - the portal owns the escalation lifecycle. The check is
  independent of the drift note, so an alert the portal closed even before
  this playbook shipped closes on its first sync.
* **Severity and name drift** update the record, normalized through the
  picklists.
* **New indicators** the SOC correlated are appended to the alert's
  description (*SOCaaS indicators (portal sync): ...*). The platform's
  indicator-extraction automation reads that field and creates the indicator
  records - extraction stays the platform's job, not the connector's.
* **New evidence**: portal attachments the alert does not have yet are
  downloaded, stored and linked, up to 10 files per run (the rest wait for
  the next run; a failed download retries too).
* **Assets**: the SOCaaS assets and endpoints become FortiSOAR asset records
  (find-or-create on name) linked to the alert - on boxes whose alerts
  module has the `assets` relationship. On boxes without it the records are
  still created, and the run summary says the link was skipped.

**FortiSOAR to portal**: analyst comments written on the alert are pushed to
the portal, each led by a *From FortiSOAR* attribution line. (The portal
does not store comment tags  -  a non-empty `tag` is rejected with
InvalidRequest  -  so the attribution rides in the text.)

Loop prevention is three-sided, so the feed never ping-pongs: pulled
comments skip anything carrying the *From FortiSOAR* attribution (those are
comments this integration pushed) and anything whose *Synced from SOCaaS*
line already exists on the alert; pushed comments skip anything carrying
that *Synced from SOCaaS* line (mirrors and status notes, never analyst
text) and anything whose text the portal already carries in pushed form
(*From FortiSOAR · \<text\>*). Every non-comment change dedups off the
alert's `sourcedata` snapshot - the fresh portal detail merged into it marks
that drift applied, so a re-run is a no-op until the portal moves again.

Evidence downloads are one batched **Download Files** connector call per run
- the platform's loop steps collapse a partially-failed result into a single
error object (live-verified on 8.0.1), which would lose the successful
downloads, so the connector answers one outcome per file instead and the
playbook ledgers only the files the portal really refused. A file the portal
keeps refusing retires after 3 attempts and is named in every run summary; a
connector outage never counts against the cap.

The playbook is part of the ingestion collection and ships active but
**unscheduled** - nothing runs until you point a schedule at it
(**Automation > Schedules**, or a `schedule_playbook` step); hourly is the
documented interval. One run makes two SOCaaS GETs per open alert, one
batched download call when evidence is pending, and at
most one POST per pushed comment - the connector paces POSTs at SOCaaS's
5/minute cap, so a backlog finishes over consecutive runs. 200 open alerts
is the per-run ceiling; raise it in the playbook's **Get SOCaaS Alerts**
step if your open volume grows past it.

All write operations respect the SOCaaS rate limits (5 POST/minute, 60
POST/hour per source IP).

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Health check says `SSLError ... EOF` reaching `customerapiauth.fortinet.com` | The platform itself cannot open a TLS session to FortiCloud (a FortiSOC tenant's egress is restricted). Install the connector on a FortiSOAR agent that has internet access (Agents > Connectors) and create the configuration bound to that agent. The playbooks' connector steps then need that agent configuration selected (the step's Configuration field), because the default sentinel resolves on the platform. |
| Health check fails | Wrong API ID, password or client id, or the API user's permission profile does not include SOCaaS. Re-check the credentials ZIP values. |
| `401` on every operation | The cached OAuth token expired and the refresh failed (for example after a password change). Re-save the configuration with the current password. |
| `RecordNotFound (no record for the given UUID)` | The UUID is not a SOCaaS alert UUID. Run the use-case playbooks on alerts that the SOCaaS ingestion created (their `sourceId` is the SOCaaS UUID), not on manually created alerts. |
| A rate-limit error naming 100 GET/min, 5 POST/min | Too many calls from one source IP. Slow the ingestion schedule (15 minutes or slower) and avoid loops over the write operations. |
| Ingestion pulls nothing new | The window is creation-date based and create-only: alerts older than the backfill window never re-enter it, and SOCaaS-side status changes do not trigger a pull. Check that the schedule is enabled; run **SOCaaS - Take Triage** for current state on one alert, and put the ingestion collection's **Sync** playbook on an hourly schedule so comments, closures, indicators, evidence and assets keep flowing after ingest. |
| An empty comment list | SOCaaS returns an empty list when the alert has no comments yet; that is success, not an error. |
| SSL verification errors | If a corporate proxy terminates TLS with a private CA, import the CA into the appliance trust store or turn Verify SSL off for that configuration. |
