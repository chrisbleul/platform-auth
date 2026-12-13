# Hinweise für Agenten (platform-auth)

## Dokumente

| Dokument | Inhalt | Wann lesen |
|---|---|---|
| [docs/PLAN.md](docs/PLAN.md) | **Was noch werden soll:** offene Vorhaben mit Status, Abhängigkeiten, offenen Entscheidungen und Verlauf | vor jeder Arbeit |
| [README.md](README.md) | Zweck, Betrieb, Entwickeln | bei Bedarf |

Prüfe Zeitangaben und Deploymentstand gegen die aktuelle Umgebung; die Dokumente sind Momentaufnahmen.

## Arbeiten mit docs/PLAN.md


1. **Auswählen:** Nimm nur ein Vorhaben mit Status `bereit`, dessen Abhängigkeiten unter „Erledigt“ stehen. Ist der Auftrag eines Menschen ein anderer, lege ihn zuerst als Vorhaben an oder ordne ihn einem bestehenden zu.
2. **Übernehmen:** Setze Status `in_arbeit`, trage in „Bearbeitung“ deinen Namen oder Branch und das Datum ein, aktualisiere „Stand“ und „Zuletzt geändert“ und committe das sofort, bevor du mit dem Code beginnst. Steht ein Vorhaben schon auf `in_arbeit`, fasse es nicht an, außer Christoph beauftragt dich ausdrücklich mit der Fortsetzung oder der letzte Verlaufseintrag meldet einen vorzeitigen Abbruch; dann „Bearbeitung“ auf dich umtragen und das im Verlauf vermerken.
3. **Nur das Eigene ändern:** Bearbeite nur die Zeile und den Abschnitt deines Vorhabens. Im **Verlauf** nur Einträge anhängen (`- JJJJ-MM-TT Name: was getan, Commit, Tests, Ausrollstand`), nie fremde Einträge umschreiben. Bei einem Merge-Konflikt in `PLAN.md` beide Seiten behalten.
4. **Zwischenstände sichern:** Bei längeren Läufen (zum Beispiel `/goal`) nach jedem abgeschlossenen Teilschritt, mindestens aber alle 30 Minuten, einen Verlaufseintrag schreiben: was erreicht ist, Commit, Testergebnis, nächster Schritt. Eintrag und Code im selben Commit. Endet ein Lauf vorzeitig (Abbruch, Kontingent, Fehler), zuletzt eintragen, wo er steht und was als Nächstes käme; der Status bleibt `in_arbeit`, damit ein Nachfolger übernehmen kann, nachdem er die Bearbeitung auf sich umgetragen hat.
5. **Mit dem Code committen:** Statuswechsel und Verlaufseintrag gehören in denselben Commit wie die Codeänderung.
6. **Belege:** `umgesetzt` nur mit grünen Tests (Befehl und Ergebnis im Verlauf). `erledigt` nur, wenn zusätzlich ausgerollt und im Betrieb geprüft wurde. Dann die Zeile aus der Übersicht entfernen, unter „Erledigt“ eine Zeile mit Datum und Commit anhängen und den Abschnitt löschen; die Details stehen in der Git-Historie.
7. **Nichts selbst entscheiden:** Offene Fragen als neue Zeile `E-n` unter „Entscheidungen“ eintragen, das Vorhaben auf `blockiert` setzen, die Abhängigkeit `E-n` eintragen und ein anderes Vorhaben nehmen. Antworten trägt nur der Projektverantwortliche ein (oder ein Agent wörtlich in seinem Auftrag, mit Datum).
8. **Neue Befunde:** Betrifft ein Befund dieses Repository, lege ein neues Vorhaben mit Status `offen` an (nächste freie Nummer im Bereich). Betrifft er eine andere Komponente, gehört er als Ticket nach Atlas (Tickets vorher mit atlas_search auf Dubletten prüfen).
9. **Ist-Zustand mitpflegen:** Ändert sich Architektur, Betrieb oder eine Grenze, aktualisiere `docs/AKTUELLER-STAND.md` im selben Commit.
10. **Prüfen:** `python3 tools/check_plan.py` muss vor jedem Commit „in Ordnung“ melden. 

