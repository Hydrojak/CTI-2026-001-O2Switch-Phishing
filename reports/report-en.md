# Technical report — CTI-2026-001

## Scope and method

Local header and MIME analysis, SHA-256, DNS/WHOIS, CT, archives and public indexes. No direct destination access. Findings derive from supplied transcripts, not raw evidence.

## Observed facts

### F01 — Message

3 Dec 2026 18:49:43 UTC; €14.26; deadline 7 Dec; o2switch / Vimexx; Proton domain renewal claim.

### F02 — SMTP

Received at Proton from 8.219.25.26; Alibaba Singapore allocation; TLS 1.3. X-Mailer claims Mugiwara Mailer V3.

### F03 — Authentication

SPF none, DKIM fail (key missing), DMARC none, ARC none; spam action. DKIM selector NXDOMAIN on 11 Dec.

### F04 — MIME

One terminal HTML part, 27,285 bytes; two identical 6,947-byte SVGs; no plain-text part.

### F05 — HTML

Two payment links on LED24; hidden 1×1 image on NexMTA; unsubscribe header on same domain; no script/form/iframe in HTML; unreplaced variable [-x-].

### F06 — DNS

LED24 and NexMTA use Cloudflare DNS; Evablut uses DomainControl. NexMTA SPF references Google, Brevo, Alibaba; two DMARC records returned.

### F07 — Registration

Evablut 2009-11-05; LED24 2017-01-13; NexMTA 2026-12-03 00:14:01 UTC (18h35m42s before delivery).

### F08 — CT

2 LED24, 8 NexMTA, 6 Evablut certificate records. NotBefore is not issuance time.

### F09 — Archives

LED24 2018 archive describes lighting retail; Evablut 2010–2026 archived presence and November 2026 commercial scan; NexMTA archive advertises mailing, PowerMTA setup and analytics.

### F10 — External observation

URLScan 3 Dec 19:15:17.769 UTC, similar LED24 hostname, HTTP 200, IIS title, Cloudflare edge; no verdict.

### F11 — Validation

40 manifest entries verified; 41 files including manifest. YARA 4.5.0 detected EML and decoded HTML; two logos and six synthetic controls did not match.

## Hypotheses and limitations

Automation likely; payment data collection probable but not observed; open tracking strongly supported but no load confirmed; Evablut spoofing plausible; LED24 misuse plausible, mechanism unknown; NexMTA responsibility and Mugiwara relationship unestablished. PowerMTA use not demonstrated. One confirmed message. OTX general: zero pulses; reputation 404, passive DNS 403; detailed URLScan 403; crt.sh 404/502. No reports does not mean no threat. Cloudflare/Alibaba IPs are shared. No representative false-positive rate.

## Recommended response

Preserve private evidence, report to providers, review existing logs and use combined signatures in alert mode. Do not attribute or block shared infrastructure based on one signal.
