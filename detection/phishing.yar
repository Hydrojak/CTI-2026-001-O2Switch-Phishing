rule PHISH_O2SWITCH_MUGIWARA_2026
{
    meta:
        description = "Detection campagne phishing o2switch"
        date = "2026-12-11"
        version = "1.0"
        confidence = "medium"
    strings:
        $brand1 = "o2switch" nocase
        $brand2 = "Vimexx" nocase
        $mailer = "Mugiwara Mailer V3" nocase
        $template1 = "BARRE BLANCHE HEADER"
        $template2 = "ENCARC MONTANT"
        $template3 = "FOOTER BLEU NUIT"
        $template4 = "[-x-]"
        $infra1 = "led24.koeln" nocase
        $infra2 = "nexmta.com/mailer-events/" nocase
    condition:
        ($brand1 and $brand2 and 2 of ($template*)) or
        ($mailer and 1 of ($infra*)) or
        (all of ($infra*) and 2 of ($template*))
}
