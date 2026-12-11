# CTI-2026-001 | O2switch impersonation
**11 décembre / December 2026 · DFIR / OSINT / Detection engineering**

[Rapport français](reports/report-fr.md) · [English report](reports/report-en.md) · [Synthèse / Executive summary](reports/executive-summary.md) · [Chronologie / Timeline](reports/timeline.md)

![Infrastructure](diagrams/infrastructure.svg)

## FR
Analyse passive d'un courriel financier frauduleux reçu le 3 décembre 2026. Un seul message confirmé, deux représentations détectées par YARA, six contrôles synthétiques et deux logos négatifs. Les éléments publics sont anonymisés : aucun courriel original, identifiant de destinataire, lien personnalisé ou jeton de suivi. Les domaines restent des références techniques, pas des accusations contre leurs titulaires.

## EN
Passive analysis of a fraudulent billing email received on 3 December 2026. One confirmed message, two YARA-positive representations, six synthetic negative controls and two negative logos. Public material excludes original email, recipient identifiers, personalized URLs and tracking tokens. Domain references are technical evidence, not allegations against owners.

## Reproduction / Reproducibility
Python 3.10+; optional YARA 4.5 and PyYAML. Run `python3 -m unittest discover -s tests -v`. For local evidence only: `python3 scripts/analyze.py /private/original.eml`; `python3 scripts/verify.py /private/dossier/manifest-sha256.txt`. `bash scripts/test-yara.sh` requires YARA. Never commit private evidence. See [validation](tests/validation.md), [IOC policy](iocs/README.md), [Sigma notes](detection/README.md), [ATT&CK](mitre/mapping.md), [disclosure](disclosure/templates.md).

## Status / État
Reconstructed from supplied terminal transcripts; original bytes not available to the repository authoring environment. No live target access or abuse report sent. The historical scan is not a second confirmed phishing sample.
