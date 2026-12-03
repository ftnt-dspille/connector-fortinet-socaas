# Setting up the Fortinet FortiGuard SOCaaS connector

This guide walks through the full setup on a FortiSOAR 8.0.1 appliance: install,
configure, verify, schedule the data ingestion, and use the two sample use-case
playbooks. The FortiSOAR screenshots are from a live appliance with the
connector installed and configured; the FortiCloud screenshots are from the IAM
area of the FortiCloud portal.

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

1. A three-playbook chain scoped to your configuration: Fetch (the connector's
   Get Alert List over a time window), Ingest (upsert into the `alerts`
   module), and the orchestration between them.
2. The first run backfills **7 days** of alerts (configurable in the Fetch
   playbook's Configuration step). After that, every run reads from the
   last-pull-time watermark, minus a 5 minute overlap, so nothing is missed
   between runs.
3. Ingest upserts keyed on `sourceId` (the SOCaaS alert UUID), so re-runs
   never duplicate. It is create-only by design: SOCaaS windows alerts on
   their creation date, which never changes, so a status change on the SOCaaS
   side does not re-enter the ingestion window. The use-case playbooks carry
   SOCaaS-side state back on demand.
4. **Client UUID (MSSP only)**: leave empty to ingest every alert the account
   can see (the account-level list covers all MSSP clients), or set it to one
   client's UUID from the Get Client List operation to scope ingestion.

## Check what landed

Filter the alerts grid on **Source = Fortinet FortiGuard SOCaaS**:

![SOCaaS alerts in the alerts grid](images/alerts-list.png)

Each alert carries the SOCaaS vocabulary: severity and status resolve to the
FortiSOAR picklists, the name, type, description and escalation path come from
the SOCaaS portal, and **Alert UUID** (`sourceId`) holds the SOCaaS alert UUID
that the playbooks key on:

![One SOCaaS alert's detail](images/alert-detail.png)

The description carries the SOCaaS-side summary (type, SLA, status, the
escalation path, and the analysis recommendation), plus the SOC report as an
attachment when the SOC team published one. The escalation path value is
masked in this screenshot.

## Use-case playbooks

The connector also installs a playbook collection, **SOC Use Cases - Fortinet
FortiGuard SOCaaS**, with two sample playbooks:

![The SOC Use Cases collection](images/use-case-playbooks.png)

Both ship **inactive**; slide the toggle to Active on the playbook list when
you are ready to use them.

### Pull the SOCaaS side of an alert (Get Alert Details and Comments)

This playbook is record-driven: it runs on an ingested SOCaaS alert and reads
the SOCaaS alert UUID from that alert's `sourceId` field, so there is nothing
to type. Open the alert, click **Execute**, and pick **SOCaaS - Get Alert
Details and Comments**:

The run pulls the full SOCaaS alert (correlated events, indicators, assets,
endpoints, forensic analysis, attachments) plus the SOCaaS comment thread, and
summarizes it in one line, for example:

    SOCaaS alert <uuid> (<portal id>) - status Closed (No Activity),
    severity High, SLA Met. Correlations: 0 events, 0 indicators, 0 assets,
    0 endpoints, 0 attachments. SOCaaS recommendation: While no immediate
    action is required... 2 comment(s) on the SOCaaS portal.

When the run finishes, the alert's **Playbook Logs** panel shows the FINISHED
run with every step green:

![A finished run, opened from the alert's Playbook Logs](images/use-case-run.png)

### Push a triage verdict back to SOCaaS (Update Alert Status)

This playbook needs analyst input, so it runs from the playbook's own
**Execute** (it does not appear in a record's Execute menu, because FortiSOAR
hides playbooks that prompt for input from that menu). In **Playbooks**, open
the SOC Use Cases collection, select **SOCaaS - Update Alert Status** and click
**Execute** with:

* **source_id**: the alert's SOCaaS UUID (the alert's `sourceId` field).
* **status**: a value from the SOCaaS closure workflow: `inprogress`,
  `confirmed`, `closed(duplicate)`, `closed(falsepositive)`,
  `closed(riskaccepted)` or `closed(resolved)`.
* **closure_notes**: why you closed it.

The playbook moves the alert through the SOCaaS workflow and leaves a comment
the Fortinet SOC team reads next to the alert in the portal.

Both write operations respect the SOCaaS rate limits (5 POST/minute, 60
POST/hour per source IP); each playbook run sends at most two POSTs.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Health check fails | Wrong API ID, password or client id, or the API user's permission profile does not include SOCaaS. Re-check the credentials ZIP values. |
| `401` on every operation | The cached OAuth token expired and the refresh failed (for example after a password change). Re-save the configuration with the current password. |
| `RecordNotFound (no record for the given UUID)` | The UUID is not a SOCaaS alert UUID. Run the use-case playbooks on alerts that the SOCaaS ingestion created (their `sourceId` is the SOCaaS UUID), not on manually created alerts. |
| A rate-limit error naming 100 GET/min, 5 POST/min | Too many calls from one source IP. Slow the ingestion schedule (15 minutes or slower) and avoid loops over the write operations. |
| Ingestion pulls nothing new | The window is creation-date based and create-only: alerts older than the backfill window never re-enter it, and SOCaaS-side status changes do not trigger a pull. Check that the schedule is enabled and use the use-case playbooks to pull current state on demand. |
| An empty comment list | SOCaaS returns an empty list when the alert has no comments yet; that is success, not an error. |
| SSL verification errors | If a corporate proxy terminates TLS with a private CA, import the CA into the appliance trust store or turn Verify SSL off for that configuration. |
