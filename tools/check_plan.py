#!/usr/bin/env python3
"""Formatprüfung für docs/PLAN.md (Muster aus dem Skill plan-cgo; Referenz: ~/AkquisitionsScreening/docs/PLAN.md).

Aufruf: python3 tools/check_plan.py [Pfad]   Rückgabe 0 = in Ordnung, 1 = Fehler.
Nur Standardbibliothek, damit das Skript in jedem Repository läuft.
"""
import re
import sys

STATUS_ACTIVE = {'offen', 'bereit', 'in_arbeit', 'blockiert', 'umgesetzt'}
STATUS_DONE = {'erledigt', 'verworfen'}
ITEM_ID = re.compile(r'^[A-Z]+-[0-9A-Z]+$')
DECISION_ID = re.compile(r'^E-[0-9]+$')
DATE = re.compile(r'\d{4}-\d{2}-\d{2}')
NONE = {'', '-', '–', '—'}


def _section(text, title):
    """Text of a level-2 section (without heading) or None."""
    match = re.search(r'^## ' + re.escape(title) + r'[ \t]*$', text, re.M)
    if not match:
        return None
    rest = text[match.end():]
    end = re.search(r'^## ', rest, re.M)
    return rest[:end.start()] if end else rest


def _table(section):
    rows = []
    for line in section.splitlines():
        line = line.strip()
        if not line.startswith('|'):
            continue
        cells = [c.strip() for c in line.strip('|').split('|')]
        if all(re.fullmatch(r':?-{3,}:?', c) for c in cells):
            continue
        rows.append(cells)
    return rows[1:] if rows else []  # erste Zeile ist der Tabellenkopf


def check(text):
    errors = []
    if not re.search(r'^Zuletzt geändert: \d{4}-\d{2}-\d{2}', text, re.M):
        errors.append('Zeile "Zuletzt geändert: JJJJ-MM-TT" fehlt.')
    sections = {}
    for title in ('Übersicht', 'Entscheidungen', 'Vorhaben', 'Erledigt'):
        sections[title] = _section(text, title)
        if sections[title] is None:
            errors.append(f'Abschnitt "## {title}" fehlt.')
    if errors:
        return errors

    decisions = {}
    for row in _table(sections['Entscheidungen']):
        if len(row) != 4:
            errors.append(f'Entscheidung mit {len(row)} statt 4 Spalten: {row[0]}')
            continue
        did, _question, _affects, answer = row
        if not DECISION_ID.match(did):
            errors.append(f'Ungültige Entscheidungs-ID: {did}')
        elif did in decisions:
            errors.append(f'Entscheidungs-ID doppelt: {did}')
        decisions[did] = answer not in NONE

    done = []
    for line in sections['Erledigt'].splitlines():
        match = re.match(r'^- ([A-Z]+-[0-9A-Z]+) ', line)
        if match:
            done.append(match.group(1))
    for iid in {i for i in done if done.count(i) > 1}:
        errors.append(f'ID unter "Erledigt" doppelt: {iid}')

    items = {}
    for row in _table(sections['Übersicht']):
        if len(row) != 6:
            errors.append(f'Übersichtszeile mit {len(row)} statt 6 Spalten: {row[0]}')
            continue
        iid, title, status, owner, deps, stand = row
        if not ITEM_ID.match(iid):
            errors.append(f'Ungültige ID: {iid}')
            continue
        if iid in items:
            errors.append(f'ID doppelt in der Übersicht: {iid}')
        if iid in done:
            errors.append(f'{iid} steht in der Übersicht und unter "Erledigt".')
        if status in STATUS_DONE:
            errors.append(f'{iid} ist "{status}": Zeile aus der Übersicht nach "Erledigt" verschieben.')
        elif status not in STATUS_ACTIVE:
            errors.append(f'{iid}: unbekannter Status "{status}".')
        if status == 'in_arbeit' and (owner in NONE or not DATE.search(owner)):
            errors.append(f'{iid} ist in_arbeit: "Bearbeitung" braucht Name und Datum.')
        if not DATE.fullmatch(stand):
            errors.append(f'{iid}: "Stand" muss ein Datum JJJJ-MM-TT sein.')
        dep_list = [] if deps in NONE else [d.strip() for d in deps.split(',') if d.strip()]
        items[iid] = (status, dep_list)

    for iid, (status, dep_list) in items.items():
        open_decisions = []
        for dep in dep_list:
            if DECISION_ID.match(dep):
                if dep not in decisions:
                    errors.append(f'{iid} verweist auf unbekannte Entscheidung {dep}.')
                elif not decisions[dep]:
                    open_decisions.append(dep)
            elif dep not in items and dep not in done:
                errors.append(f'{iid} hängt von unbekanntem Vorhaben {dep} ab.')
            elif dep == iid:
                errors.append(f'{iid} hängt von sich selbst ab.')
        if status == 'blockiert' and not open_decisions:
            errors.append(f'{iid} ist blockiert, verweist aber auf keine offene Entscheidung (E-…).')
        if status in ('bereit', 'in_arbeit', 'umgesetzt') and open_decisions:
            errors.append(f'{iid} ist {status}, hängt aber an offener Entscheidung {", ".join(open_decisions)}: Status "blockiert".')

    headings = {}
    body = sections['Vorhaben']
    matches = list(re.finditer(r'^### ([A-Z]+-[0-9A-Z]+)\b.*$', body, re.M))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        nxt = re.search(r'^### ', body[match.end():end], re.M)
        headings[match.group(1)] = body[match.end():match.end() + nxt.start()] if nxt else body[match.end():end]
    for iid in items:
        if iid not in headings:
            errors.append(f'{iid}: Abschnitt "### {iid} …" unter "## Vorhaben" fehlt.')
        elif '**Verlauf**' not in headings[iid]:
            errors.append(f'{iid}: Abschnitt braucht einen Teil "**Verlauf**".')
    for iid in headings:
        if iid not in items:
            errors.append(f'Abschnitt {iid} hat keine Zeile in der Übersicht (erledigt? dann Abschnitt entfernen).')
    return errors


def main(argv):
    path = argv[1] if len(argv) > 1 else 'docs/PLAN.md'
    try:
        with open(path, encoding='utf-8') as handle:
            text = handle.read()
    except OSError as exc:
        print(f'{path}: nicht lesbar ({exc})')
        return 1
    errors = check(text)
    for error in errors:
        print(f'{path}: {error}')
    if not errors:
        print(f'{path}: in Ordnung')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
