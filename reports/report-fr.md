# Rapport technique — CTI-2026-001

## Périmètre et méthode

Analyse locale des en-têtes et du MIME, empreintes SHA-256, DNS/WHOIS, CT, archives et index publics. Aucun accès direct à la destination. Les résultats proviennent des transcriptions fournies, pas des fichiers bruts.

## Faits observés

### F01 — Message

3 déc. 2026 18:49:43 UTC ; 14,26 € ; échéance 7 déc. ; o2switch / Vimexx ; renouvellement du domaine Proton.

### F02 — SMTP

Réception Proton depuis 8.219.25.26 ; allocation Alibaba Singapour ; TLS 1.3. X-Mailer déclare Mugiwara Mailer V3.

### F03 — Authentication

SPF none, DKIM fail (clé absente), DMARC none, ARC none ; classement spam. Sélecteur DKIM NXDOMAIN le 11 déc.

### F04 — MIME

Une partie HTML terminale de 27 285 octets ; deux SVG identiques de 6 947 octets ; aucun texte brut.

### F05 — HTML

Deux liens de paiement LED24 ; image masquée 1×1 NexMTA ; désabonnement sur ce domaine ; aucun script/formulaire/iframe HTML ; variable [-x-].

### F06 — DNS

LED24 et NexMTA utilisent Cloudflare DNS ; Evablut DomainControl. SPF NexMTA référence Google, Brevo, Alibaba ; deux DMARC retournés.

### F07 — Registration

Evablut 05/11/2009 ; LED24 13/01/2017 ; NexMTA 03/12/2026 00:14:01 UTC (18 h 35 min 42 s avant réception).

### F08 — CT

2 certificats LED24, 8 NexMTA, 6 Evablut. NotBefore ne date pas l’émission.

### F09 — Archives

Archive LED24 2018 : commerce de luminaires ; présence archivée Evablut 2010–2026 et scan commercial novembre 2026 ; archive NexMTA : mailing, installation PowerMTA et analytics.

### F10 — External observation

URLScan 3 déc. 19:15:17.769 UTC, nom LED24 similaire, HTTP 200, titre IIS, frontal Cloudflare ; aucun verdict.

### F11 — Validation

40 entrées du manifeste vérifiées ; 41 fichiers manifeste inclus. YARA 4.5.0 détecte EML et HTML ; deux logos et six contrôles synthétiques négatifs.

## Hypothèses et limites

Automatisation probable ; collecte bancaire probable mais non observée ; suivi des ouvertures fortement étayé mais aucun chargement confirmé ; usurpation Evablut plausible ; détournement LED24 plausible, mécanisme inconnu ; responsabilité NexMTA et relation Mugiwara non établies. Aucun usage PowerMTA démontré. Un seul message confirmé. OTX general : zéro Pulse ; réputation 404, DNS passif 403 ; URLScan détaillé 403 ; crt.sh 404/502. Absence de signalement ≠ absence de menace. Les IP Cloudflare/Alibaba sont mutualisées. Aucun taux de faux positifs représentatif.

## Réponse recommandée

Préserver les preuves privées, signaler aux prestataires, vérifier les journaux existants et utiliser les signatures combinées en mode alerte. Ne pas attribuer ni bloquer les infrastructures mutualisées sur un seul signal.
