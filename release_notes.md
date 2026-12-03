# Release notes for Fortinet FortiGuard SOCaaS connector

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
