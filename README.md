# Investigating failed Windows logons with Microsoft Sentinel

**Oladayo Suara · Azure SOC lab · October 2026**

A 24-hour Microsoft Sentinel query returned **15,203 failed Windows logons** on my Azure lab VM. I used KQL to inspect the source IPs and targeted accounts, enriched the events with a GeoIP watchlist, and built a workbook to visualise the results. I then extended the guided lab with a scheduled detection for repeated network logon failures.

![Colour-coded workbook map showing approximate source locations for failed logons](failed-logon-workbook.png)

*Workbook view. The markers show approximate GeoIP locations. The totals displayed by the workbook belong to its own view and should be read separately from the 24-hour Sentinel count.*

## From host logs to Sentinel

I deployed a Windows VM and used the Windows Security Events via Azure Monitor Agent connector to collect security events. I verified that the records were queryable in the Log Analytics workspace’s `SecurityEvent` table and investigated them in Microsoft Sentinel.

```mermaid
flowchart LR
    VM["Windows VM"] --> AMA["Azure Monitor Agent"]
    AMA --> LOGS["Log Analytics"]
    LOGS --> SENTINEL["Microsoft Sentinel"]
```

![Windows Event Viewer filtered to Event ID 4625, showing seven audit failures](windows-event-viewer-4625.png)

*On 13 October, the filtered Windows Security log showed seven Event ID 4625 failures between 09:42:58 and 09:47:31, as displayed on the VM. In a detailed event, I checked the source address, target account and failure substatus.*

## Investigation findings

| Check | Result |
| --- | --- |
| Count Event ID 4625 by computer | One 24-hour Sentinel query returned **15,203 failures** on the lab VM. |
| Group failures by source IP | In a separate rolling 24-hour query, the largest source-IP count was **3,063**. I also recorded the sampled target account names and the first and last timestamps for each source. |
| Review successful network logons | A targeted Event ID 4624, Logon Type 3 query returned one **ANONYMOUS LOGON** record from a different source IP than the 855-event burst. Its relationship to the broader failed activity remained unverified. |

[Failed logons by computer](failed-logons-by-computer.kql) reproduces the host aggregation. Select a 24-hour interval with lab data in the Logs time picker.

I used a GeoIP watchlist to enrich source addresses and summarised failures by reported city and country before plotting the workbook. GeoIP estimates where an IP address is registered or observed. The lookup alone cannot establish who initiated the traffic or where they were located.

[View the aggregated GeoIP query results](geoip-query-results.png)

## Detection extension

I enabled a medium-severity scheduled analytics rule for Event ID 4625 and Logon Type 3. It looked for **20 or more failures per source IP and computer** in a ten-minute lookback, ran every five minutes, and was mapped to MITRE ATT&CK **T1110**.

In a separate historical KQL test, I grouped network failures into five-minute buckets. The largest bucket held **855 failures from one source IP**, beginning at **06:35 UTC on 20 October 2026**. This result exceeded the detection threshold. Scheduled execution and alert or incident creation remained unverified.

[Historical five-minute validation query](failed-network-logons.kql) is adapted from the screenshot for reuse. Set the host and time interval before running it.

## What I would investigate next

I would correlate successful and failed logons by host, source IP, account and time, then check supporting host activity before deciding whether to escalate. The observed failures warrant investigation. Unauthorised access remained unconfirmed.

## References

- Lab inspiration: Josh Madakor’s Azure SOC home lab walkthrough.
- [Microsoft Learn — SecurityEvent table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [Microsoft Learn — Example queries for SecurityEvent](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/securityevent)
