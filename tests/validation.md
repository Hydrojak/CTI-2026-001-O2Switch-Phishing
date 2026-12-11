# Validation / Validation report

## Observed in the original investigation / Observé dans l'investigation
YARA 4.5.0: EML and decoded HTML matched; two SVGs and six synthetic negative controls did not match (10 file checks, one real message, not ten independent samples). Original SHA-256 verified; 40 manifest entries returned OK. These are transcript-derived results, not reruns in this build.

## Rebuilt repository / Dépôt reconstruit
Eight Python unit tests passed: MIME, SVG, manifest positive and negative checks, CSV, STIX reference integrity and pattern shape, XML diagrams, domain regex, Sigma YAML parsing. The expected `a: FAIL` in test output is the deliberate tampering test. Bash script syntax passed. YARA engine and official STIX/Sigma validators were unavailable here; synthetic YARA fixtures supplied for local execution. No backend SIEM test or representative false-positive corpus.

Huit tests Python réussis ; le FAIL de l'exemple d'intégrité est attendu. Pas de nouvelle exécution YARA ni de validation normative STIX/Sigma dans cet environnement. Les tests sur le vrai message sont rapportés d'après les transcriptions.
