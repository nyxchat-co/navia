# Nyx Transparency Report

> Template. The first report is published after launch. Text in *italics* is guidance for the
> author and is removed from a published report. Numbers are exact counts; a zero is written
> as 0, never left out.

**Period:** *YYYY-MM-DD to YYYY-MM-DD (half-year)*
**Published:** *YYYY-MM-DD*
**Previous report:** *link, or "none"*

## 1. Requests for user data

*Count every request received in the period from a government body, court, law-enforcement
agency or private litigant, in any country, whether or not it was valid.*

| Country | Authority type | Requests received | Accounts or identifiers named | Requests where data was produced | Requests refused or withdrawn |
|---|---|---|---|---|---|
| *country* | *court / police / regulator / civil* | 0 | 0 | 0 | 0 |
| **Total** | | 0 | 0 | 0 | 0 |

For each request where data was produced, state the categories:

| Category | Times produced |
|---|---|
| Undelivered message ciphertext | 0 |
| DID-to-account bindings | 0 |
| Push registration data | 0 |
| Encrypted attachment blobs and their metadata | 0 |
| Organisation gateway data (whistle metadata, sealed content) | 0 |
| Server logs | 0 |
| Billing or account-purchase data | 0 |
| Other (describe) | 0 |

*Explain each refusal in one line: no jurisdiction, overbroad, data does not exist, and so on.*

## 2. What we were able to provide, and what we were not

*Keep this section in every report and update it if the system changes.*

Nyx's servers do not hold message keys. Whatever the request, we cannot produce message
content, attachment content, contact lists, group memberships, profile names, or the identity
of the source of a whistle. What the servers do hold, and for how long, is listed in section
4.4 of the [security whitepaper](whitepaper.md).

## 3. Requests to remove content or close accounts

| Country | Authority type | Requests | Complied | Refused |
|---|---|---|---|---|
| *country* | | 0 | 0 | 0 |

*Include requests to remove an organisation from the whistle directory.*

## 4. Orders we may not describe

*If a lawful order forbids disclosure of a request, count it here in the widest band the law
permits. If no such order exists, the sentence below stays as it is.*

In this period we received no order that we are forbidden to disclose.

Statements we can make as of the publication date:

- We have not been required to build a means of access to message content into any Nyx
  software or service.
- We have not been required to change the software delivered to any user or organisation.
- We have not handed over any signing key, including the directory signing key and the app
  signing keys.
- We have not been required to keep logs or metadata beyond what the whitepaper describes.

*Remove any statement that is no longer true, and do not replace it. Do not reword the
remaining ones.*

## 5. Security incidents

| Date found | What happened | Data affected | Users notified | Fixed |
|---|---|---|---|---|
| *date* | | | *yes / no / not needed, and why* | *date* |

*Include incidents at our hosting or push providers that affected Nyx. Write "None" if there
were none.*

## 6. Vulnerability reports

| | Count |
|---|---|
| Reports received at the security contact | 0 |
| Confirmed as vulnerabilities | 0 |
| Fixed in the period | 0 |
| Open at the end of the period | 0 |
| Advisories published | 0 |

*Link each published advisory.*

## 7. Audits and reviews

*List each external audit or review that started, ended or was published in the period: who
did it, what it covered, where the report is. If none: "No independent audit took place in
this period."*

## 8. Changes that affect what we can see or store

*List every change in the period to retention periods, logging, the data the mediator or the
gateway stores, the third parties involved (push, hosting), and the location of the servers.
Link the whitepaper revision. Write "None" if nothing changed.*

## 9. Method

*One paragraph: how requests are logged, who counts them, and who signed off this report.*

Corrections to earlier reports are listed here with the date of the correction.
