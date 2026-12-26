"""NTI-153 held-out set 8: 48 fictional documents, written 2026-12-22 by a separate writer from a short brief, without access to the rules or earlier sets.

Purpose: test data for a tool that reads title, authors, date, type,
organisation and language from a document.
Security: static data only; no real people, addresses or contact details (CWE-359).

Format: DOCS is a list of (id, container, markdown_text, expected) tuples.

Answer conventions:
- title: the heading or subject line as written. When the heading only names the
  kind of document and a headline or subject line follows, that headline or
  subject is the title, without its label. None if there is neither.
- authors: the people who wrote, signed, issued or approved the document, or are
  its named contact person. Given and family names only, exactly as written,
  without honorifics, titles, ranks, degrees or roles. Never a company,
  department or mailbox; never people only quoted, addressed, attending or
  mentioned. [] if there is none. In order of appearance.
- date: the document's own date as YYYY-MM-DD, or None if it gives no full date.
- doc_type: memo, letter, report, invoice, minutes, paper, press_release,
  policy, manual, or other (newsletters, notices and bulletins are "other").
- organization: the issuing organisation, name only, exactly as written and
  without a leading article; None if there is none.
- language: ISO 639-1 code.
"""

DOCS = [
    ("h01", "docx", """
# MEMORANDUM

**Harrowgate Freight Lines, Inc.**

| | |
|---|---|
| **To:** | All dock supervisors, Dayton and Toledo terminals |
| **From:** | Priscilla Oyelaran, Director of Terminal Operations |
| **CC:** | Mitch Dabrowski |
| **Date:** | October 6, 2026 |
| **Re:** | Winter shift bids and forklift recertification |

Shift bids for the winter schedule open Monday and close at noon the following Friday. Please print the bid sheets and post them next to the time clock; do not take bids by text message.

A few points that caused confusion last year:

- Seniority is counted from the hire date, not from the date of transfer to the terminal.
- Anyone whose forklift card expires before January 31 must recertify *before* bidding on a dock shift.
- Part-time employees may bid on a maximum of three shifts per week.

Mitch has reserved the training room in Toledo for recertification on October 14 and 15. Dayton staff may attend either session, and mileage will be reimbursed at the usual rate.

If you have a crew member on leave, call them. We do not want a repeat of last winter, when two people learned about their new schedule from a coworker.

Thank you for getting this done on time.
""", {
        "title": "Winter shift bids and forklift recertification",
        "authors": ["Priscilla Oyelaran"],
        "date": "2026-10-06",
        "doc_type": "memo",
        "organization": "Harrowgate Freight Lines, Inc.",
        "language": "en",
    }),
    ("h02", "pdf", """
Tischlerei Brombacher & Söhne GmbH
Sägewerkstraße 14 · 79999 Oberwiesental-Au

Frau
Annegret Lohmüller
Lindenhof 3
79998 Kirchwies

Kundennummer: 20417
Leistungszeitraum: 24.08.–04.09.2026
Rechnungsdatum: 11.09.2026
Ihr Ansprechpartner: Yusuf Karadeniz

# Rechnung Nr. 2026-0388

Sehr geehrte Frau Lohmüller,

für die ausgeführten Arbeiten berechnen wir Ihnen wie vereinbart:

| Pos. | Bezeichnung | Menge | Einzelpreis | Gesamt |
|---|---|---|---|---|
| 1 | Einbauschrank Eiche, geölt, nach Aufmaß | 1 Stk. | 3.480,00 € | 3.480,00 € |
| 2 | Innentür kürzen und neu einhängen | 2 Stk. | 85,00 € | 170,00 € |
| 3 | Montage, Facharbeiterstunde | 11 Std. | 62,00 € | 682,00 € |

Zwischensumme: 4.332,00 €
zzgl. 19 % MwSt.: 823,08 €
**Rechnungsbetrag: 5.155,08 €**

Zahlbar innerhalb von 14 Tagen ohne Abzug. Bitte geben Sie bei der Überweisung die Rechnungsnummer an. Die gelieferte Ware bleibt bis zur vollständigen Bezahlung unser Eigentum.

Wir danken für Ihren Auftrag und wünschen Ihnen viel Freude mit dem neuen Schrank.

Geschäftsführer: Ortwin Brombacher · Amtsgericht Kirchwies HRB 00000 · Bankverbindung siehe Rückseite
""", {
        "title": "Rechnung Nr. 2026-0388",
        "authors": ["Yusuf Karadeniz"],
        "date": "2026-09-11",
        "doc_type": "invoice",
        "organization": "Tischlerei Brombacher & Söhne GmbH",
        "language": "de",
    }),
    ("h03", "html", """
**COMMUNIQUÉ DE PRESSE**

Saint-Aubin-les-Étangs, le 3 mars 2026

# La médiathèque Claire-Fontaine rouvre ses portes après dix-huit mois de travaux

*Un fonds enrichi, une salle de musique et des horaires élargis le dimanche*

La Communauté de communes du Val d'Orsonne a le plaisir d'annoncer la réouverture de la médiathèque Claire-Fontaine, samedi 14 mars à 10 heures. Fermé depuis septembre 2024, le bâtiment a été entièrement isolé et rendu accessible aux personnes à mobilité réduite.

« Nous voulions un lieu où l'on puisse rester une heure ou une journée, sans avoir à se justifier », explique Bénédicte Artaud, vice-présidente chargée de la culture.

**Au programme de la journée inaugurale :**

- 10 h : visite commentée du bâtiment
- 11 h 30 : lecture pour les 3-6 ans
- 15 h : concert de l'école de musique intercommunale
- 17 h : verre de l'amitié

L'inscription est désormais gratuite pour tous les habitants du territoire. Les abonnements payés en 2024 seront remboursés sur demande.

---

**Contact presse**
Mamadou Kerbrat, chargé de communication
presse@valdorsonne.example
""", {
        "title": "La médiathèque Claire-Fontaine rouvre ses portes après dix-huit mois de travaux",
        "authors": ["Mamadou Kerbrat"],
        "date": "2026-03-03",
        "doc_type": "press_release",
        "organization": "Communauté de communes du Val d'Orsonne",
        "language": "fr",
    }),
    ("h04", "odt", """
# COMUNIDAD DE PROPIETARIOS RESIDENCIAL LAS ADELFAS

## Acta de la Junta General Ordinaria

En Villaseca del Llano, a 19 de mayo de 2026, siendo las 19:30 horas, se reúnen en segunda convocatoria, en el portal 2, los propietarios que se relacionan a continuación.

**Asistentes:** D. Emilio Barragán (1.º A), D.ª Fátima Benjelloun (2.º C), D.ª Rosario Iturbe (3.º B), D. Germán Pulido (bajo). Representados: 4.

### Orden del día

1. Lectura y aprobación del acta anterior
2. Cuentas del ejercicio 2025
3. Reparación de la cubierta
4. Ruegos y preguntas

### Acuerdos

**Primero.** Se aprueba el acta anterior por unanimidad.

**Segundo.** Se aprueban las cuentas, con un saldo a favor de 6.214,37 €.

**Tercero.** Se acepta el presupuesto más económico de los tres presentados, por 18.900 € más IVA, que se abonará en tres derramas. Vota en contra el propietario del bajo.

**Cuarto.** La señora Iturbe pide que se cambie la bombilla del garaje.

Y sin más asuntos que tratar, se levanta la sesión a las 20:50 horas, de lo que como secretario doy fe.

| V.º B.º La Presidenta | El Secretario-Administrador |
|---|---|
| Fdo.: Fátima Benjelloun | Fdo.: Joaquín Ledesma Ortuño |
""", {
        "title": "Acta de la Junta General Ordinaria",
        "authors": ["Fátima Benjelloun", "Joaquín Ledesma Ortuño"],
        "date": "2026-05-19",
        "doc_type": "minutes",
        "organization": "COMUNIDAD DE PROPIETARIOS RESIDENCIAL LAS ADELFAS",
        "language": "es",
    }),
    ("h05", "pdf", """
# Moss Cover as a Low-Cost Indicator of Roof Drainage Failure in Rural Schools

Tamsin Holloway^1^, Rajesh Venkataraman^2^ and Ingeborg Haugland^1,\\*^

^1^ Department of Building Science, University of Carrick Sound
^2^ Institute for Rural Infrastructure, Mandapur

\\* Corresponding author

Received 12 January 2026; accepted 28 April 2026

## Abstract

Blocked or undersized gutters are a common cause of damp in small school buildings, yet inspections are rare because they need access equipment. We tested whether moss cover, estimated from ground-level photographs, predicts drainage faults. Across 63 schools, buildings with more than 20 % moss cover on the lowest course of tiles were 3.4 times as likely to have a confirmed fault. Agreement between two untrained raters was good (κ = 0.71).

**Keywords:** damp, maintenance, school buildings, visual inspection

## 1. Introduction

Maintenance budgets for rural schools are usually set per pupil, which penalises small buildings with large roofs. Earlier work by Penrose and Achebe relied on drone surveys, a method few districts can afford.

## 2. Methods

Caretakers took four photographs of each building in dry weather. Two raters scored them independently. A roofer, who did not see the scores, then inspected each gutter.

## References

[1] Penrose, L., & Achebe, C. (2021). Roofs from above. *Journal of Imaginary Construction*, 8(2), 11–29.
""", {
        "title": "Moss Cover as a Low-Cost Indicator of Roof Drainage Failure in Rural Schools",
        "authors": ["Tamsin Holloway", "Rajesh Venkataraman", "Ingeborg Haugland"],
        "date": "2026-04-28",
        "doc_type": "paper",
        "organization": "University of Carrick Sound",
        "language": "en",
    }),
    ("h06", "docx", """
**Liceo Scientifico Statale "Ondina Marchetti"**
Via dei Tigli 40 – 00000 Borgo Sant'Elia

Prot. n. 2281/C27

Borgo Sant'Elia, 22 settembre 2026

Ai genitori degli alunni delle classi terze
LORO SEDI

**Oggetto: Avvio dei percorsi di orientamento e incontro informativo**

Gentili genitori,

con la presente si comunica che dal mese di ottobre le classi terze prenderanno parte ai percorsi di orientamento previsti dal piano dell'offerta formativa. Gli studenti svolgeranno complessivamente trenta ore, in parte a scuola e in parte presso enti e aziende del territorio.

Per illustrare il calendario e rispondere alle vostre domande, è convocato un incontro **giovedì 1° ottobre alle ore 17.30** in aula magna. Sarà presente la referente del progetto, prof.ssa Giulia Tedeschi.

Vi preghiamo di restituire entro il 9 ottobre il modulo di autorizzazione allegato, firmato da entrambi i genitori. In mancanza del modulo l'alunno non potrà partecipare alle uscite.

Ringraziando per la consueta collaborazione, si porgono cordiali saluti.

Il Dirigente Scolastico
*Prof. Amedeo Rinaldesi*

Allegato: modulo di autorizzazione
""", {
        "title": "Avvio dei percorsi di orientamento e incontro informativo",
        "authors": ["Amedeo Rinaldesi"],
        "date": "2026-09-22",
        "doc_type": "letter",
        "organization": "Liceo Scientifico Statale \"Ondina Marchetti\"",
        "language": "it",
    }),
    ("h07", "odt", """
# Beleid thuiswerken en bereikbaarheid

Stichting Woonzorg De Lindeboom

| Versie | Status | Vastgesteld op | Vastgesteld door |
|---|---|---|---|
| 2.1 | Definitief | 14 april 2026 | Marloes Terpstra, bestuurder |

## 1. Doel

Dit beleid beschrijft wanneer medewerkers thuis mogen werken en welke afspraken daarbij gelden. Het vervangt de tijdelijke regeling uit 2022.

## 2. Voor wie

Het beleid geldt voor alle medewerkers met een kantoorfunctie. Medewerkers in de directe zorg vallen er niet onder, tenzij zij administratieve taken uitvoeren.

## 3. Uitgangspunten

- Thuiswerken gebeurt altijd in overleg met de leidinggevende.
- Je werkt minimaal twee dagen per week op locatie.
- Je bent tijdens kantooruren telefonisch bereikbaar.
- Cliëntgegevens mogen niet worden geprint of op eigen apparatuur worden opgeslagen.

## 4. Vergoeding

De thuiswerkvergoeding bedraagt € 2,40 per dag en wordt maandelijks met het salaris uitbetaald. Voor een beeldscherm of bureaustoel kun je één keer per vijf jaar een aanvraag indienen.

## 5. Evaluatie

De ondernemingsraad en de bestuurder evalueren dit beleid elk jaar in het najaar.
""", {
        "title": "Beleid thuiswerken en bereikbaarheid",
        "authors": ["Marloes Terpstra"],
        "date": "2026-04-14",
        "doc_type": "policy",
        "organization": "Stichting Woonzorg De Lindeboom",
        "language": "nl",
    }),
    ("h08", "html", """
# The Allotment Gazette

*Quarterly newsletter of the Pennywell Lane Allotment Society — Summer 2026*

## From the shed

Well, that was a wet spring. If your plot is under water, you are not alone: numbers 14 to 22 are all waiting for the ditch to be dug out, and the council has promised a digger "shortly".

## Dates for your diary

- **Sat 11 July** – Potato weigh-in, 11am by the water butts
- **Sun 2 August** – Open afternoon, teas from 2pm (cakes needed!)
- **Sat 19 September** – Produce show, entries on the table by 9.30

## Plot news

Welcome to Hyacinth Boateng on plot 7 and to the Szymański family, who have taken on the jungle formerly known as plot 31. Good luck to them.

## Reminders

Please lock the bottom gate. Hosepipes are for filling cans only, and bonfires are not allowed before 1 October. Rents are due at the end of August and can be handed in at the hut on Sunday mornings.

## Recipe corner

Too many courgettes? Grate them, squeeze out the water, and hide them in a chocolate cake. Nobody will know.
""", {
        "title": "The Allotment Gazette",
        "authors": [],
        "date": None,
        "doc_type": "other",
        "organization": "Pennywell Lane Allotment Society",
        "language": "en",
    }),
    ("h09", "docx", """
**Instituto Regional de Águas do Sertãozinho**
Diretoria de Monitoramento Ambiental

# Relatório de Qualidade da Água – Bacia do Rio Pirajuçara do Norte

**Período de referência:** janeiro a junho de 2026
**Data de emissão:** 17/07/2026

## 1. Apresentação

Este relatório reúne os resultados das campanhas de coleta realizadas em oito pontos da bacia. As amostras foram analisadas no laboratório central do Instituto.

## 2. Resultados

| Ponto | OD (mg/L) | Turbidez (NTU) | Situação |
|---|---|---|---|
| P1 – Nascente | 7,9 | 4 | Boa |
| P4 – Ponte velha | 5,2 | 38 | Regular |
| P7 – Distrito industrial | 3,1 | 91 | Ruim |

O ponto P7 ficou abaixo do limite de oxigênio dissolvido em cinco das seis coletas. Nos demais pontos não houve variação importante em relação a 2025.

## 3. Recomendações

1. Vistoriar os lançamentos entre os pontos P6 e P7.
2. Repetir a coleta no período de seca.
3. Instalar uma sonda contínua na ponte velha.

## Equipe responsável

Elaboração: Tainá Vasconcelos Brito, engenheira ambiental
Revisão: Hiroshi Nakamura Lopes, químico
Aprovação: Dra. Conceição Amaral, diretora
""", {
        "title": "Relatório de Qualidade da Água – Bacia do Rio Pirajuçara do Norte",
        "authors": ["Tainá Vasconcelos Brito", "Hiroshi Nakamura Lopes", "Conceição Amaral"],
        "date": "2026-07-17",
        "doc_type": "report",
        "organization": "Instituto Regional de Águas do Sertãozinho",
        "language": "pt",
    }),
    ("h10", "pdf", """
# Protokoll der Mitgliederversammlung

**Ruderverein Hasselsee 1908 e. V.**

Datum: Freitag, 20. März 2026
Ort: Bootshaus, Clubraum
Beginn: 19:05 Uhr, Ende: 21:40 Uhr
Anwesend: 47 stimmberechtigte Mitglieder (siehe Anwesenheitsliste)
Versammlungsleitung: Heiner Wohlgemuth

**TOP 1 – Begrüßung**
Der Vorsitzende stellt die ordnungsgemäße Einladung und die Beschlussfähigkeit fest. Die Versammlung gedenkt des verstorbenen Ehrenmitglieds Karl Pfeifle.

**TOP 2 – Kassenbericht**
Schatzmeisterin Leyla Aydın berichtet über Einnahmen von 38.412 € und Ausgaben von 35.977 €. Die Kassenprüfer bestätigen eine einwandfreie Buchführung.

**TOP 3 – Entlastung des Vorstands**
Dem Vorstand wird bei 5 Enthaltungen Entlastung erteilt.

**TOP 4 – Neuer Vierer**
Der Antrag auf Anschaffung eines gebrauchten Gig-Vierers (max. 9.000 €) wird mit 39 Ja-Stimmen, 6 Nein-Stimmen und 2 Enthaltungen angenommen.

**TOP 5 – Verschiedenes**
Das Anrudern findet am 18. April statt. Für den Arbeitsdienst am Steg werden noch Helfer gesucht.

Für die Richtigkeit:

Dörte Klaasen
Schriftführerin
""", {
        "title": "Protokoll der Mitgliederversammlung",
        "authors": ["Dörte Klaasen"],
        "date": "2026-03-20",
        "doc_type": "minutes",
        "organization": "Ruderverein Hasselsee 1908 e. V.",
        "language": "de",
    }),
    ("h11", "odt", """
Flat 4, 27 Marchbank Terrace
Eastcombe

8th February 2026

The Lettings Manager
Corrigan & Pike Property Services
Eastcombe

Dear Ms Whitlock,

**Return of deposit – Flat 2, 9 Tannery Row**

I moved out of the above flat on 12 December and handed the keys to your colleague Darren the same afternoon. It is now more than eight weeks later and I have not received my deposit of £875, nor any explanation of why it is being held.

I would like to remind you that:

1. the check-out report describes the flat as "clean and in good order";
2. the mark on the bedroom carpet was recorded when I moved in;
3. my final meter readings were sent to you on 13 December.

Please pay the full amount into the account you used for my rent refund last summer within fourteen days of the date of this letter. If I do not hear from you by then I will ask the deposit scheme to settle the matter.

I would much rather sort this out between ourselves, so do ring me if anything is unclear.

Yours sincerely,

*Nkechi Adebayo-Finch*

Nkechi Adebayo-Finch
""", {
        "title": "Return of deposit – Flat 2, 9 Tannery Row",
        "authors": ["Nkechi Adebayo-Finch"],
        "date": "2026-02-08",
        "doc_type": "letter",
        "organization": None,
        "language": "en",
    }),
    ("h12", "html", """
NOTA DE PRENSA

# Solvenia Energía invertirá 42 millones de euros en una planta de baterías en Tordelaguna

- La instalación creará 120 empleos directos durante la construcción
- Entrará en funcionamiento a finales de 2028

**Valdehita, 9 de junio de 2026.** Solvenia Energía ha anunciado hoy la construcción de una planta de almacenamiento con baterías en el término municipal de Tordelaguna. El proyecto, que ya cuenta con la autorización ambiental, permitirá guardar la electricidad producida por los parques solares de la comarca.

«Tordelaguna tiene sol, suelo industrial y, sobre todo, ganas», ha señalado la consejera delegada de la compañía, Maite Echeandía, durante la presentación en el ayuntamiento. El alcalde, Rubén Cifuentes, ha destacado que la mitad de los contratos se reservará a trabajadores de la zona.

Las obras comenzarán en otoño y se desarrollarán en dos fases. La empresa abrirá una oficina de información para los vecinos en la plaza Mayor.

**Sobre Solvenia Energía**

Fundada en 2009, la compañía gestiona 31 parques solares y eólicos en cuatro países y cuenta con 640 empleados.

*Más información: Departamento de Comunicación, prensa@solvenia.example*
""", {
        "title": "Solvenia Energía invertirá 42 millones de euros en una planta de baterías en Tordelaguna",
        "authors": [],
        "date": "2026-06-09",
        "doc_type": "press_release",
        "organization": "Solvenia Energía",
        "language": "es",
    }),
    ("h13", "pdf", """
Chambre des métiers de la Haute-Vernière
Observatoire de l'artisanat

# L'apprentissage dans les métiers de bouche

## Rapport d'enquête 2025-2026

Rédigé par Solène Guivarc'h et Idriss Benkirane

Novembre 2026

### Synthèse

Entre octobre 2025 et mars 2026, 214 entreprises artisanales ont répondu à notre questionnaire. Une sur trois déclare avoir renoncé à recruter un apprenti, faute de candidats ou de logement à proximité.

### Principaux résultats

| Métier | Entreprises interrogées | Postes non pourvus |
|---|---|---|
| Boulangerie | 96 | 41 |
| Boucherie | 58 | 33 |
| Pâtisserie | 60 | 12 |

Les ruptures de contrat surviennent surtout au cours des trois premiers mois. Les maîtres d'apprentissage citent les horaires et les transports ; les jeunes, eux, évoquent d'abord le manque d'accompagnement.

### Pistes d'action

1. Créer un parc de chambres conventionnées près des centres de formation.
2. Proposer un entretien à trois à la fin du premier mois.
3. Mieux faire connaître les aides existantes, que 38 % des entreprises ignorent.

Les données détaillées figurent en annexe et peuvent être obtenues auprès de l'Observatoire.
""", {
        "title": "L'apprentissage dans les métiers de bouche",
        "authors": ["Solène Guivarc'h", "Idriss Benkirane"],
        "date": None,
        "doc_type": "report",
        "organization": "Chambre des métiers de la Haute-Vernière",
        "language": "fr",
    }),
    ("h14", "docx", """
# Gifts and Hospitality Policy

**Brackenridge Mutual Insurance**

## Purpose

We want our customers and suppliers to know that decisions are made on merit. This policy explains what employees may accept, what they must decline, and what must be written down.

## Scope

It applies to everyone who works for us, including contractors and members of the board.

## What you may accept

- Small promotional items such as pens, calendars and notebooks
- Meals during a working meeting, up to $50 per person
- Flowers or chocolates that can be shared with the team

## What you must decline

Cash, gift cards, travel, and event tickets worth more than $50 are never acceptable, regardless of the occasion. Do not accept anything during an active tender.

## Recording

Enter every offer over $20 in the gifts register within five business days, *including offers you turned down*.

## Breaches

Failure to follow this policy may lead to disciplinary action.

## Document control

| Item | Detail |
|---|---|
| Policy owner | Cordelia Nakashima, Chief Compliance Officer |
| Approved by | Thaddeus Mbeki, Chair of the Audit Committee |
| Effective date | 01/15/2026 |
| Next review | January 2028 |
""", {
        "title": "Gifts and Hospitality Policy",
        "authors": ["Cordelia Nakashima", "Thaddeus Mbeki"],
        "date": "2026-01-15",
        "doc_type": "policy",
        "organization": "Brackenridge Mutual Insurance",
        "language": "en",
    }),
    ("h15", "html", """
# Werkzaamheden aan de Molenkade: dit verandert er voor u

*Bericht aan de bewoners en ondernemers van de Molenkade en omgeving*

Gemeente Oosterwaard, 27 augustus 2026

Vanaf maandag 7 september vervangt aannemer Van Drunen het riool onder de Molenkade. Tegelijk krijgt de straat nieuwe bomen en een breder trottoir. Het werk duurt ongeveer tien weken.

## Wat merkt u ervan?

- De Molenkade is dicht voor auto's tussen de Brugstraat en het Havenplein.
- Voetgangers kunnen er altijd langs. Fietsers volgen de gele borden.
- Uw afval zet u op de gewone dag neer bij het verzamelpunt op de hoek van de Brugstraat.
- Op werkdagen kan er vanaf 7.00 uur geluid zijn.

## Parkeren

Bewoners met een vergunning kunnen tijdens het werk gratis parkeren op het Havenplein. U hoeft daarvoor niets aan te vragen.

## Vragen?

Kom langs op de inloopavond op woensdag 2 september, tussen 19.00 en 20.30 uur in buurthuis De Schakel. Of neem contact op met onze omgevingsmanager, Soufiane El Hamdaoui, via molenkade@oosterwaard.example.
""", {
        "title": "Werkzaamheden aan de Molenkade: dit verandert er voor u",
        "authors": ["Soufiane El Hamdaoui"],
        "date": "2026-08-27",
        "doc_type": "other",
        "organization": "Gemeente Oosterwaard",
        "language": "nl",
    }),
    ("h16", "odt", """
Stadtwerke Mühlingen AöR
Kundenservice · Am Wasserturm 1 · 00000 Mühlingen

Herrn
Tadeusz Wieczorek
Gartenstraße 58
00000 Mühlingen

Unser Zeichen: KS-ha/4471
Mühlingen, den 5. November 2026

**Austausch Ihres Wasserzählers**

Sehr geehrter Herr Wieczorek,

der Wasserzähler in Ihrem Haus muss nach Ablauf der Eichfrist ausgetauscht werden. Unser Monteur kommt dazu am

**Dienstag, 24. November 2026, zwischen 8 und 11 Uhr**

zu Ihnen. Der Austausch dauert rund zwanzig Minuten und ist für Sie kostenlos.

Bitte sorgen Sie dafür, dass der Zähler frei zugänglich ist. Während der Arbeiten muss das Wasser kurz abgestellt werden. Falls Sie den Termin nicht wahrnehmen können, rufen Sie uns bitte spätestens drei Werktage vorher an.

Unsere Mitarbeiter weisen sich auf Verlangen aus. Lassen Sie niemanden in Ihr Haus, der keinen Dienstausweis vorzeigen kann.

Vielen Dank für Ihr Verständnis.

Mit freundlichen Grüßen

i. A. Sabine Hartungen          i. A. Milan Petrović
Kundenservice                   Netzbetrieb
""", {
        "title": "Austausch Ihres Wasserzählers",
        "authors": ["Sabine Hartungen", "Milan Petrović"],
        "date": "2026-11-05",
        "doc_type": "letter",
        "organization": "Stadtwerke Mühlingen AöR",
        "language": "de",
    }),
    ("h17", "docx", """
**Studio Tecnico Ferrante & Okonkwo**
Ingegneria e topografia
P. IVA 00000000000

Spett.le
Cantina Sociale di Monteverna Soc. Coop.
Contrada Pozzo Vecchio
Monteverna

# FATTURA N. 57/2026

Data: 30/06/2026
Rif. ordine: incarico del 14/04/2026

| Descrizione | Q.tà | Prezzo unitario | Importo |
|---|---|---|---|
| Rilievo topografico terreno, foglio 12 | 1 | € 1.250,00 | € 1.250,00 |
| Restituzione grafica in formato digitale | 1 | € 480,00 | € 480,00 |
| Sopralluogo aggiuntivo del 28 maggio | 2 | € 110,00 | € 220,00 |

| | |
|---|---|
| Imponibile | € 1.950,00 |
| Contributo cassa 4% | € 78,00 |
| IVA 22% | € 446,16 |
| **Totale fattura** | **€ 2.474,16** |

Modalità di pagamento: bonifico bancario a 30 giorni data fattura, fine mese.

In caso di ritardo saranno applicati gli interessi di mora previsti dalla legge. Eventuali contestazioni devono pervenire per iscritto entro otto giorni dal ricevimento della presente.

Documento privo di valore fiscale: l'originale è disponibile nel cassetto elettronico del cliente.
""", {
        "title": "FATTURA N. 57/2026",
        "authors": [],
        "date": "2026-06-30",
        "doc_type": "invoice",
        "organization": "Studio Tecnico Ferrante & Okonkwo",
        "language": "it",
    }),
    ("h18", "pdf", """
# KettlePro 300 Countertop Water Boiler

## Installation and User Guide

Thank you for choosing a Wexcombe appliance. Read these instructions before first use and keep them for later.

### 1. Safety

- Do not immerse the base in water.
- Keep the cord away from the edge of the counter.
- The appliance is not intended for use by children under eight.

### 2. What is in the box

1. Boiler with lid
2. Drip tray
3. Limescale filter
4. This guide

### 3. First use

1. Rinse the tank and fill it to the MAX line.
2. Press **BOIL** and wait for the light to turn green.
3. Discard the water. Repeat once.

### 4. Troubleshooting

| Problem | Cause | What to do |
|---|---|---|
| Red light flashes | Tank empty | Refill and press RESET |
| Water tastes of plastic | Not rinsed | Repeat first use |
| Slow boiling | Limescale | Descale, see section 5 |

### 5. Descaling

Descale every two months in hard-water areas. Use a citric acid solution, never bleach.

---

Wexcombe Domestic Appliances Ltd
Document no. KP300-UG-EN, Rev. C
Issued 2 September 2025
""", {
        "title": "KettlePro 300 Countertop Water Boiler",
        "authors": [],
        "date": "2025-09-02",
        "doc_type": "manual",
        "organization": "Wexcombe Domestic Appliances Ltd",
        "language": "en",
    }),
    ("h19", "html", """
**PREFEITURA MUNICIPAL DE SERRA DOS IPÊS**
Secretaria Municipal de Saúde

**AVISO**

# Campanha de vacinação contra a gripe

A Secretaria Municipal de Saúde informa que a campanha de vacinação contra a gripe começa na próxima segunda-feira, dia 13, em todas as unidades básicas do município.

**Quem pode se vacinar nesta etapa:**

- pessoas com 60 anos ou mais;
- gestantes e puérperas;
- crianças de 6 meses a 5 anos;
- profissionais de saúde e da educação.

**O que levar:** documento com foto, cartão do SUS e caderneta de vacinação. Quem não tiver a caderneta também será atendido.

**Horário:** das 8h às 16h30, sem fechar para o almoço. No sábado, dia 18, haverá plantão na UBS Central e na escola do Jardim Bela Vista.

Moradores acamados podem pedir a vacinação em casa. Basta que um familiar procure o agente comunitário da sua rua.

A vacina é gratuita e segura. Não deixe para a última hora!

Serra dos Ipês, 8 de abril de 2026.

**Ubirajara Fontenele**
Secretário Municipal de Saúde
""", {
        "title": "Campanha de vacinação contra a gripe",
        "authors": ["Ubirajara Fontenele"],
        "date": "2026-04-08",
        "doc_type": "other",
        "organization": "PREFEITURA MUNICIPAL DE SERRA DOS IPÊS",
        "language": "pt",
    }),
    ("h20", "odt", """
**Laboratoires Pharmélia**
Site de Bréval

# NOTE DE SERVICE

**Émetteur :** Ghislaine Tran-Morvan, responsable des ressources humaines
**Destinataires :** ensemble du personnel de production
**Date :** 12/05/2026
**Objet :** Organisation des congés d'été et permanences

Comme chaque année, l'activité de production sera réduite du 27 juillet au 21 août. Les lignes 2 et 3 seront arrêtées ; la ligne 1 fonctionnera avec une équipe réduite.

Merci de respecter les règles suivantes :

- les demandes de congés sont à déposer avant le 29 mai dans l'outil habituel ;
- chaque équipe doit garantir la présence d'au moins deux personnes habilitées ;
- en cas de demandes concurrentes, la priorité est donnée aux parents d'enfants scolarisés, puis à l'ancienneté.

Les salariés volontaires pour la permanence du mois d'août bénéficieront d'une prime de 35 € par jour. Ils sont invités à se signaler auprès de leur chef d'équipe.

Le restaurant d'entreprise sera fermé du 3 au 14 août. Une salle équipée de réfrigérateurs et de micro-ondes restera accessible.

Je vous remercie de votre compréhension et vous souhaite, avec un peu d'avance, un bel été.
""", {
        "title": "Organisation des congés d'été et permanences",
        "authors": ["Ghislaine Tran-Morvan"],
        "date": "2026-05-12",
        "doc_type": "memo",
        "organization": "Laboratoires Pharmélia",
        "language": "fr",
    }),
    ("h21", "pdf", """
*Cuadernos de Etnografía Rural, vol. 17, núm. 2 (2026)*

# El trueque de semillas en los mercados serranos: memoria, confianza y variedad

**Nahuel Quispe Arancibia**
Universidad Provincial de Los Molles

**Leticia Domínguez Haddad**
Universidad Provincial de Los Molles

## Resumen

Este artículo analiza el intercambio de semillas en tres mercados semanales de la sierra. A partir de 41 entrevistas y ocho meses de observación, se muestra que el trueque no responde solo a la falta de dinero, sino que funciona como una prueba pública de confianza. Las familias que más intercambian conservan, en promedio, casi el doble de variedades de maíz.

**Palabras clave:** semillas, trueque, mercados, agrobiodiversidad

## Abstract

This article studies seed exchange in three weekly highland markets and argues that barter works as a public test of trust.

## 1. Introducción

«La semilla que se vende se olvida; la que se cambia, vuelve», nos dijo doña Eulogia, vendedora de 72 años. La frase resume una idea repetida en casi todas las entrevistas.

## 2. Metodología

Se visitaron los mercados cada semana entre marzo y octubre. Las entrevistas se grabaron con consentimiento y se transcribieron completas.

## 3. Conclusiones

Proteger estos mercados es también una forma de conservar la diversidad agrícola.
""", {
        "title": "El trueque de semillas en los mercados serranos: memoria, confianza y variedad",
        "authors": ["Nahuel Quispe Arancibia", "Leticia Domínguez Haddad"],
        "date": None,
        "doc_type": "paper",
        "organization": "Universidad Provincial de Los Molles",
        "language": "es",
    }),
    ("h22", "docx", """
# Friends of Dunmarrow Station

## Minutes of the committee meeting held on Tuesday 15 September 2026 in the Waiting Room

**Present:** Alasdair Muir (chair), Geraldine Fox, Parveen Chaudhry, Owen Prosser
**Apologies:** Rev. Hilary Stubbs

**1. Minutes of the last meeting**
Agreed as a true record.

**2. Matters arising**
The noticeboard has been repaired. The clock has not. Owen to chase the clockmaker again.

**3. Planters**
Parveen reported that the platform planters had survived the summer thanks to the school watering rota. It was agreed to spend up to £120 on spring bulbs.

**4. Treasurer's report**
Balance at 31 August: £1,846.20. The quiz night raised £312.

**5. Accessibility**
The train operator has replied at last. A ramp survey is planned for November. Geraldine will ask to attend.

**6. Any other business**
Someone has been feeding the station cat sausages. Please stop.

| Action | Who | By |
|---|---|---|
| Chase clockmaker | Owen | 30 Sept |
| Order bulbs | Parveen | 10 Oct |
| Contact survey team | Geraldine | End Oct |

**Next meeting:** Tuesday 20 October, 7pm

*Minutes taken by Geraldine Fox*
""", {
        "title": "Minutes of the committee meeting held on Tuesday 15 September 2026 in the Waiting Room",
        "authors": ["Geraldine Fox"],
        "date": "2026-09-15",
        "doc_type": "minutes",
        "organization": "Friends of Dunmarrow Station",
        "language": "en",
    }),
    ("h23", "html", """
Pressemitteilung Nr. 41/2026

# Zoo Falkenrode freut sich über Nachwuchs bei den Schneeleoparden

**Falkenrode, 18. Juni 2026** – Im Zoo Falkenrode sind erstmals seit elf Jahren Schneeleoparden zur Welt gekommen. Die beiden Jungtiere wurden bereits Anfang Mai geboren und haben die kritische erste Phase gut überstanden. Mutter Samira kümmert sich vorbildlich um die Kleinen.

„Wir haben bewusst gewartet, bis wir sicher sein konnten, dass beide trinken und zunehmen“, sagt Zootierärztin Dr. Wiebke Sandvoss. Bei der ersten Untersuchung wogen die Geschwister 1,9 und 2,1 Kilogramm.

Besucherinnen und Besucher müssen sich noch etwas gedulden: Voraussichtlich ab Mitte Juli dürfen die Jungtiere auf die Außenanlage. Bis dahin sind sie täglich ab 11 Uhr auf einem Bildschirm im Tigerhaus zu sehen.

Namen haben die beiden noch nicht. Vorschläge nimmt der Zoo bis zum 5. Juli über seine Internetseite entgegen.

**Hinweis für die Redaktionen:** Bildmaterial steht im Pressebereich zum Herunterladen bereit.

Pressekontakt:
Nguyen Thi Lan
Zoo Falkenrode gGmbH
presse@zoo-falkenrode.example
""", {
        "title": "Zoo Falkenrode freut sich über Nachwuchs bei den Schneeleoparden",
        "authors": ["Nguyen Thi Lan"],
        "date": "2026-06-18",
        "doc_type": "press_release",
        "organization": "Zoo Falkenrode gGmbH",
        "language": "de",
    }),
    ("h24", "odt", """
# Bridge Inspection Report: Cutler's Ford Footbridge

| Field | Entry |
|---|---|
| Structure no. | FB-0219 |
| Client | Ashmere District Council |
| Inspected by | Kwabena Osei-Lindqvist |
| Checked by | Morag Tulloch |
| Date of inspection | 21 April 2026 |
| Date of report | 6 May 2026 |
| Prepared by | Stannard Rowe Consulting Engineers |

## Summary

The footbridge is in fair condition and may stay open. Two of the timber deck boards need replacing at once and the downstream handrail should be refixed before the summer.

## Observations

- **Deck:** boards 14 and 15 are soft over about a third of their width.
- **Handrail:** three loose posts on the downstream side.
- **Abutments:** light scour at the north bank, no movement since 2023.
- **Steelwork:** paint failing locally, no loss of section measured.

## Recommendations

| Priority | Work | Estimated cost |
|---|---|---|
| 1 – immediate | Replace boards 14 and 15 | £340 |
| 2 – within 3 months | Refix handrail posts | £900 |
| 3 – within 2 years | Repaint steelwork | £7,500 |

## Limits of this inspection

Parts below water level were viewed from the bank only. No diving survey was carried out.
""", {
        "title": "Bridge Inspection Report: Cutler's Ford Footbridge",
        "authors": ["Kwabena Osei-Lindqvist", "Morag Tulloch"],
        "date": "2026-05-06",
        "doc_type": "report",
        "organization": "Stannard Rowe Consulting Engineers",
        "language": "en",
    }),
    ("h25", "docx", """
**Basisschool Het Kompas – Medezeggenschapsraad**

# Notulen MR-vergadering 10 februari 2026

Aanwezig: Femke Hoekstra (voorzitter), Bram de Wit, Chandni Ramdin, Joost Verhulst
Afwezig met kennisgeving: Ilse van Beek
Notulist: Chandni Ramdin

**1. Opening en vaststelling agenda**
De voorzitter opent de vergadering om 19.35 uur. De agenda wordt ongewijzigd vastgesteld.

**2. Schooltijden**
De directie stelt voor om vanaf het nieuwe schooljaar met een continurooster te werken. De oudergeleding wil eerst een peiling onder alle ouders. Afgesproken wordt dat de peiling in maart wordt gehouden.

**3. Begroting**
De begroting laat een klein tekort zien van € 3.200. De MR geeft een positief advies, met de opmerking dat het budget voor boeken niet verder mag dalen.

**4. Schoolplein**
De klimtoestellen zijn afgekeurd. Bram vraagt twee offertes op.

**5. Rondvraag en sluiting**
Joost vraagt aandacht voor de verkeersdrukte bij de ingang. De vergadering sluit om 21.10 uur.

**Actielijst**

| Wat | Wie | Wanneer |
|---|---|---|
| Peiling ouders opstellen | Femke | 1 maart |
| Offertes klimtoestel | Bram | 15 maart |
""", {
        "title": "Notulen MR-vergadering 10 februari 2026",
        "authors": ["Chandni Ramdin"],
        "date": "2026-02-10",
        "doc_type": "minutes",
        "organization": "Basisschool Het Kompas",
        "language": "nl",
    }),
    ("h26", "pdf", """
OFFICINE BELTRAMELLI S.p.A.

# Manuale d'uso e manutenzione
## Impastatrice a spirale mod. IS-40

Edizione 3 – 15 ottobre 2025

### Avvertenze generali

Il presente manuale è parte integrante della macchina e deve essere conservato per tutta la sua durata. Il fabbricante declina ogni responsabilità per danni derivanti da un uso improprio.

### Dati tecnici

| Caratteristica | Valore |
|---|---|
| Capacità massima di impasto | 40 kg |
| Potenza | 1,5 kW |
| Peso | 115 kg |

### Messa in funzione

1. Posizionare la macchina su una superficie piana.
2. Verificare che la tensione di rete corrisponda a quella indicata sulla targhetta.
3. Abbassare la griglia di protezione: con la griglia aperta la macchina non parte.
4. Premere il pulsante verde.

### Pulizia

Prima di ogni operazione scollegare la spina. Pulire la vasca con acqua tiepida e una spugna morbida; non usare getti d'acqua né prodotti a base di cloro.

### Manutenzione periodica

- Ogni mese: controllare la tensione della cinghia.
- Ogni sei mesi: ingrassare la catena.
- Ogni due anni: far revisionare la macchina da un tecnico autorizzato.
""", {
        "title": "Impastatrice a spirale mod. IS-40",
        "authors": [],
        "date": "2025-10-15",
        "doc_type": "manual",
        "organization": "OFFICINE BELTRAMELLI S.p.A.",
        "language": "it",
    }),
    ("h27", "html", """
**FOR IMMEDIATE RELEASE**

# Lakeshore Robotics Team Heads to National Finals With a Robot Built From Scrap

*Students spent $212 on a machine that beat rivals with budgets fifty times larger*

PORT ELLERY, Mich. — March 30, 2026 — The Port Ellery High School robotics team, known as the Rust Buckets, has qualified for the National Student Robotics Finals after winning the Great Lakes regional on Saturday.

The team's robot, "Gladys," was assembled almost entirely from parts salvaged from washing machines, a treadmill and a broken snowblower.

"The other teams laughed until she started moving," said sophomore Destiny Alvarado, who designed the lifting arm. Coach Bill Tran said the students had worked every Saturday since October.

The finals take place May 8–10. The team needs to raise $6,500 for travel and is hosting a pancake breakfast on April 11 in the school cafeteria.

**About the Port Ellery Education Foundation**
The Port Ellery Education Foundation is a volunteer nonprofit that has supported student clubs since 1994.

**Media contact:**
Jolene Ruiz-Hartwell
Port Ellery Education Foundation
media@peef.example

###
""", {
        "title": "Lakeshore Robotics Team Heads to National Finals With a Robot Built From Scrap",
        "authors": ["Jolene Ruiz-Hartwell"],
        "date": "2026-03-30",
        "doc_type": "press_release",
        "organization": "Port Ellery Education Foundation",
        "language": "en",
    }),
    ("h28", "odt", """
Associação Cultural Terras de Aldonça
Largo do Pelourinho, 2
Vila Nova de Aldonça

Exma. Senhora
Dra. Filipa Corte-Real
Vereadora da Cultura
Câmara Municipal de Aldonça

Vila Nova de Aldonça, 26 de janeiro de 2026

**Assunto: Pedido de cedência do Cineteatro para o Festival de Contos**

Exma. Senhora Vereadora,

A nossa associação organiza, desde 2014, o Festival de Contos ao Serão. A edição deste ano realiza-se nos dias 22 a 24 de maio e contará com narradores de Portugal, Cabo Verde e Galiza.

Vimos, por este meio, solicitar a cedência gratuita do Cineteatro Municipal nas três noites do festival, entre as 18h00 e as 24h00, bem como o apoio de um técnico de som.

Em contrapartida, comprometemo-nos a:

- reservar cinquenta lugares por noite para as escolas do concelho;
- incluir o logótipo do Município em todos os materiais;
- deixar a sala limpa e arrumada no final de cada sessão.

Ficamos ao dispor para uma reunião, na data que for mais conveniente.

Com os melhores cumprimentos,

O Presidente da Direção,

Dr. Edmilson Tavares Rocha
""", {
        "title": "Pedido de cedência do Cineteatro para o Festival de Contos",
        "authors": ["Edmilson Tavares Rocha"],
        "date": "2026-01-26",
        "doc_type": "letter",
        "organization": "Associação Cultural Terras de Aldonça",
        "language": "pt",
    }),
    ("h29", "docx", """
# Politique de protection des données personnelles

Mutuelle Horizon Partagé

*Version 4 – applicable à compter du 1er juillet 2026*

## Article 1 – Objet

La présente politique décrit la manière dont la Mutuelle recueille, utilise et conserve les données de ses adhérents, de leurs ayants droit et de ses salariés.

## Article 2 – Données recueillies

Seules les données nécessaires à la gestion du contrat sont demandées :

- identité et coordonnées ;
- composition du foyer ;
- informations bancaires pour les remboursements.

## Article 3 – Durée de conservation

| Catégorie | Durée |
|---|---|
| Contrat en cours | Durée de l'adhésion |
| Contrat résilié | 5 ans |
| Demande sans suite | 1 an |

## Article 4 – Vos droits

Vous pouvez à tout moment demander l'accès à vos données, leur rectification ou leur effacement. Une réponse vous est adressée dans un délai d'un mois.

## Article 5 – Responsabilités

Chaque salarié est tenu de signaler sans délai toute perte ou tout accès non autorisé. Le non-respect de cette politique peut entraîner une sanction.

Déléguée à la protection des données : Aïssatou Lemonnier
Approuvé par le directeur général, Pierre-Yves Castagnède
""", {
        "title": "Politique de protection des données personnelles",
        "authors": ["Aïssatou Lemonnier", "Pierre-Yves Castagnède"],
        "date": "2026-07-01",
        "doc_type": "policy",
        "organization": "Mutuelle Horizon Partagé",
        "language": "fr",
    }),
    ("h30", "pdf", """
# INVOICE

**Mei-Ling Strand – Illustration & Lettering**

| | |
|---|---|
| Invoice number | MLS-0093 |
| Invoice date | 14 August 2026 |
| Payment due | 13 September 2026 |
| Your reference | PO 7718 |

**Bill to:**
Accounts Payable
Thistledown Children's Books
Unit 6, Old Rope Works

| Description | Qty | Rate | Amount |
|---|---|---|---|
| Cover illustration, *The Goose Who Wouldn't* | 1 | £650.00 | £650.00 |
| Interior spot drawings, black and white | 12 | £45.00 | £540.00 |
| Hand-lettered title | 1 | £180.00 | £180.00 |
| Extra revision round (agreed by phone with Hugo) | 1 | £90.00 | £90.00 |

Subtotal: £1,460.00
VAT: not applicable
**Total due: £1,460.00**

Please pay by bank transfer, quoting the invoice number. Bank details are on the attached sheet and have not changed since the last job; if you ever get a message saying they have, please ring me first.

Rights: single edition, UK and Ireland, for a period of five years. Original artwork remains my property and will be collected after printing.

Thank you, it was a joy to draw that goose.
""", {
        "title": "INVOICE",
        "authors": ["Mei-Ling Strand"],
        "date": "2026-08-14",
        "doc_type": "invoice",
        "organization": "Mei-Ling Strand – Illustration & Lettering",
        "language": "en",
    }),
    ("h31", "html", """
# Guía rápida para la reserva de aulas y equipos

**Servicio de Informática – Universidad Politécnica de Montalbán**
Última actualización: 03/02/2026

Esta guía explica cómo reservar un aula, un proyector o un ordenador portátil. Está dirigida al profesorado y al personal administrativo.

## Antes de empezar

Necesita su usuario corporativo y una conexión a la red de la Universidad. Desde casa, active primero la VPN.

## Cómo hacer una reserva

1. Entre en el portal del empleado y pulse **Reservas**.
2. Elija el edificio y la fecha.
3. Seleccione una franja libre (aparece en verde).
4. Indique el motivo y el número de asistentes.
5. Pulse **Confirmar**. Recibirá un correo en pocos minutos.

## Cambiar o anular

Puede modificar la reserva hasta 24 horas antes. Las reservas no anuladas cuentan para el límite mensual de diez.

## Problemas frecuentes

- **No aparece ninguna aula:** compruebe que ha elegido el campus correcto.
- **El sistema no acepta la fecha:** solo se puede reservar con 60 días de antelación.
- **No llega el correo:** revise la carpeta de correo no deseado.

---
Autor de la guía: Anselmo Piqueras
""", {
        "title": "Guía rápida para la reserva de aulas y equipos",
        "authors": ["Anselmo Piqueras"],
        "date": "2026-02-03",
        "doc_type": "manual",
        "organization": "Universidad Politécnica de Montalbán",
        "language": "es",
    }),
    ("h32", "odt", """
# Jahresbericht 2025

## Tafelladen Grünwinkel

Herausgeber: Sozialwerk Nordheide e. V.

### Vorwort

Liebe Freundinnen und Freunde,

das vergangene Jahr hat uns viel abverlangt. Im Schnitt kamen jede Woche 286 Haushalte zu uns, so viele wie noch nie. Dass trotzdem niemand mit leerer Tasche gehen musste, verdanken wir unseren 74 Ehrenamtlichen und den Märkten der Umgebung.

### Zahlen auf einen Blick

| | 2024 | 2025 |
|---|---|---|
| Haushalte pro Woche | 241 | 286 |
| Gerettete Lebensmittel (t) | 188 | 203 |
| Ehrenamtliche | 69 | 74 |
| Spenden in Euro | 41.300 | 47.850 |

### Was uns beschäftigt hat

Im Mai fiel der Kühlwagen aus. Dank einer Spendenaktion konnte er schon im Juli ersetzt werden. Seit September bieten wir außerdem mittwochs eine Sprechstunde zu Anträgen und Bescheiden an.

### Ausblick

2026 möchten wir die Ausgabe am Samstag ausbauen und die Wartezeiten verkürzen. Dafür suchen wir vor allem Fahrerinnen und Fahrer.

Nordheide, im Februar 2026

*Roswitha Engelbrecht und Samuel Tesfaye*
Projektleitung
""", {
        "title": "Jahresbericht 2025",
        "authors": ["Roswitha Engelbrecht", "Samuel Tesfaye"],
        "date": None,
        "doc_type": "report",
        "organization": "Sozialwerk Nordheide e. V.",
        "language": "de",
    }),
    ("h33", "docx", """
# Kurzanleitung Beamer und Tonanlage im Gemeindesaal

*Stand: 01.12.2025, erstellt von Gernot Achleitner (Technikteam)*

Bitte vor jeder Veranstaltung lesen. Die Anlage ist einfach zu bedienen, wenn man die Reihenfolge einhält.

## Einschalten

1. Hauptschalter links neben der Bühne auf „1“ stellen.
2. Zwei Minuten warten. Wirklich!
3. Beamer mit der weißen Fernbedienung einschalten.
4. Laptop mit dem HDMI-Kabel am Rednerpult verbinden.
5. Mischpult: Regler 1 (Funkmikrofon) und Regler 3 (Laptop) langsam hochschieben.

## Ausschalten

Zuerst alle Regler auf null, dann den Beamer ausschalten. Den Hauptschalter erst umlegen, wenn der Lüfter des Beamers nicht mehr läuft.

## Wenn etwas nicht geht

| Störung | Abhilfe |
|---|---|
| Kein Bild | Taste „Source“ drücken, bis HDMI 2 erscheint |
| Es pfeift | Mikrofon weiter weg von den Lautsprechern halten |
| Kein Ton | Stummschalter am Mischpult prüfen |
| Mikrofon tot | Akku tauschen, Ersatz liegt in der Schublade |

## Und zum Schluss

Bitte Kabel aufrollen, nicht knicken, und Schäden ins rote Heft eintragen. Danke!
""", {
        "title": "Kurzanleitung Beamer und Tonanlage im Gemeindesaal",
        "authors": ["Gernot Achleitner"],
        "date": "2025-12-01",
        "doc_type": "manual",
        "organization": None,
        "language": "de",
    }),
    ("h34", "pdf", """
# Hortas escolares e hábitos alimentares: um estudo em quatro escolas públicas

Jurema Potiguara dos Santos
Caio Zimmermann Prado
Ngozi Ferreira Lima

*Faculdade de Educação, Universidade Estadual do Vale do Jaguaraí*

**Resumo:** Este trabalho investiga se a participação em hortas escolares altera o consumo de verduras entre alunos do 4º ano. Acompanhamos 187 crianças durante um ano letivo. Nas turmas com horta, o consumo de verduras no almoço aumentou 28%, contra 6% nas turmas sem horta. O efeito foi maior quando as próprias crianças escolhiam o que plantar.

**Palavras-chave:** horta escolar; alimentação; ensino fundamental.

## 1 Introdução

A merenda é, para muitas crianças, a principal refeição do dia. Segundo Moura (2019), a rejeição a verduras diminui quando o alimento é familiar. Falta saber se plantar basta para criar essa familiaridade.

## 2 Método

As sobras do almoço foram pesadas duas vezes por semana. As professoras registraram as atividades em um diário.

## 3 Considerações finais

Os resultados sugerem que a horta funciona melhor como parte da aula do que como atividade isolada.

## Referências

MOURA, A. *Comer na escola*. Editora Imaginária, 2019.

Artigo submetido em 11 de março de 2026 e aprovado em 25 de agosto de 2026.
""", {
        "title": "Hortas escolares e hábitos alimentares: um estudo em quatro escolas públicas",
        "authors": ["Jurema Potiguara dos Santos", "Caio Zimmermann Prado", "Ngozi Ferreira Lima"],
        "date": "2026-08-25",
        "doc_type": "paper",
        "organization": "Universidade Estadual do Vale do Jaguaraí",
        "language": "pt",
    }),
    ("h35", "html", """
# Acceptable Use of School Devices

Kestrel Hill Academy provides laptops and tablets to pupils in Years 7 to 11. This policy sets out how they may be used. Pupils and parents are asked to read it together.

## The rules

1. Your device is for learning. Games may be played only when a teacher says so.
2. Never share your password, not even with a friend.
3. Do not film or photograph anyone without asking them first.
4. Do not try to get around the web filter.
5. Bring the device to school charged.

## Loss and damage

Report any loss or damage to the IT office on the same day. Accidental damage is covered once per school year. After that, families may be asked to pay up to £50 towards the repair.

## Monitoring

The school logs the websites visited on its devices. Logs are kept for twelve months and are seen only by the safeguarding team.

## If the rules are broken

A first breach leads to a conversation with the form tutor. Repeated or serious breaches may mean that the device is withdrawn.

*Approved by the governing body on 7 July 2026. To be reviewed in summer 2027.*
""", {
        "title": "Acceptable Use of School Devices",
        "authors": [],
        "date": "2026-07-07",
        "doc_type": "policy",
        "organization": "Kestrel Hill Academy",
        "language": "en",
    }),
    ("h36", "odt", """
# Verbale di riunione del Consiglio Direttivo n. 6

Il giorno **28 maggio 2026**, alle ore 21.00, presso la sede sociale di via Roncaglia 8, si è riunito il Consiglio Direttivo dell'A.S.D. Pallavolo Castelmora per discutere il seguente

**ordine del giorno**

1. Bilancio della stagione sportiva
2. Iscrizioni al campionato 2026/27
3. Rinnovo delle divise
4. Varie ed eventuali

Sono presenti i consiglieri Loredana Pastorelli, Dritan Hoxha, Elisabetta Conti Mazzei e Ivan Scarpellini. Assente giustificato: Franco Buonocore.

**Punto 1.** Il tesoriere illustra il bilancio, che si chiude con un avanzo di € 1.120. Il Consiglio approva all'unanimità.

**Punto 2.** Si delibera di iscrivere tre squadre: under 14, under 18 e prima divisione femminile.

**Punto 3.** Vengono esaminati due preventivi. Si sceglie il secondo, a condizione che la consegna avvenga entro il 10 settembre.

**Punto 4.** Si propone di organizzare un torneo estivo in piazza. La discussione è rinviata alla prossima riunione.

Null'altro essendovi da deliberare, la seduta è tolta alle ore 22.45.

Letto, approvato e sottoscritto.

La Presidente                    Il Segretario
Loredana Pastorelli              Dritan Hoxha
""", {
        "title": "Verbale di riunione del Consiglio Direttivo n. 6",
        "authors": ["Loredana Pastorelli", "Dritan Hoxha"],
        "date": "2026-05-28",
        "doc_type": "minutes",
        "organization": "A.S.D. Pallavolo Castelmora",
        "language": "it",
    }),
    ("h37", "docx", """
Puerto Almendro, 4 de noviembre de 2026

Sr. Don Wenceslao Tapia
Gerente
Autobuses Costa Brisa, S.A.
Presente

Estimado señor Tapia:

Le escribo porque el pasado viernes 30 de octubre olvidé una maleta pequeña de color verde en el autobús de las 17:15 que va de Puerto Almendro a San Gaspar. Me di cuenta al llegar a casa y llamé de inmediato a la terminal, pero nadie supo decirme nada.

La maleta contiene ropa, unos lentes de lectura y, lo más importante, un cuaderno con las recetas de mi abuela. No tiene valor para nadie más, pero para mi familia es irremplazable.

Mi asiento era el número 23, junto a la ventana. Adjunto una copia del boleto y una fotografía de la maleta.

Le agradecería mucho que preguntara al conductor de ese día y que revisaran el depósito de objetos perdidos. Puedo pasar a recogerla en cualquier terminal y pagaré con gusto los gastos que haya.

Quiero añadir que el conductor fue muy amable durante todo el viaje.

Sin otro particular, y en espera de su pronta respuesta, le saluda atentamente,

Xiomara Beltrán Kuri
""", {
        "title": None,
        "authors": ["Xiomara Beltrán Kuri"],
        "date": "2026-11-04",
        "doc_type": "letter",
        "organization": None,
        "language": "es",
    }),
    ("h38", "pdf", """
# Bijen in de stad

**Eindrapport van de tellingen 2023–2025**

In opdracht van de provincie Zuidermeer

Auteurs: ir. Wouter Blankestijn, dr. Anh Pham en Jet Kooistra MSc
Uitgave: Ecologisch Adviesbureau Veldwerk B.V.
Datum: 16-03-2026
Rapportnummer: EAV-26-08

## Samenvatting

Drie jaar lang telden vrijwilligers bijen op 52 plekken in vijf steden. In totaal zijn 74 soorten gevonden, waarvan negen op de rode lijst staan. Bermen die maar één keer per jaar worden gemaaid, hadden gemiddeld twee keer zoveel soorten als bermen die vaker worden gemaaid.

## Resultaten per type plek

| Type | Aantal plekken | Gemiddeld aantal soorten |
|---|---|---|
| Berm, 1x maaien | 14 | 22 |
| Berm, vaker maaien | 16 | 11 |
| Stadspark | 12 | 17 |
| Bedrijventerrein | 10 | 9 |

## Conclusies en advies

- Maai minder vaak en voer het maaisel af.
- Laat op zonnige plekken stukken grond onbegroeid.
- Kies bij nieuwe aanplant voor inheemse soorten.

## Dankwoord

Wij danken alle vrijwilligers, en in het bijzonder Gerda Smallegange, die geen enkele telling heeft gemist.
""", {
        "title": "Bijen in de stad",
        "authors": ["Wouter Blankestijn", "Anh Pham", "Jet Kooistra"],
        "date": "2026-03-16",
        "doc_type": "report",
        "organization": "Ecologisch Adviesbureau Veldwerk B.V.",
        "language": "nl",
    }),
    ("h39", "html", """
# Vide-grenier du quartier des Tanneurs : inscriptions ouvertes

Le Comité des fêtes des Tanneurs organise son grand vide-grenier annuel le **dimanche 7 juin**, de 7 h à 18 h, place du Lavoir et dans les rues voisines.

## Vous voulez vendre ?

- Emplacement de 3 mètres : 9 €
- Emplacement de 6 mètres : 16 €
- Gratuit pour les moins de 14 ans (jouets et livres uniquement)

Les emplacements sont réservés aux particuliers. Apportez une copie de votre pièce d'identité, votre règlement et le bulletin rempli à la boulangerie du Lavoir ou au local du Comité, le mercredi de 17 h à 19 h.

## Le jour même

Installation à partir de 6 h. Aucune voiture ne pourra circuler après 7 h. Merci de repartir avec vos invendus : l'an dernier, nous avons ramassé quatre canapés !

## On a besoin de vous

Il nous manque des bras pour le montage du samedi soir et pour la buvette. Une heure ou une journée, tout est bon à prendre, et le repas des bénévoles est offert.

Buvette, crêpes et musique toute la journée. En cas de pluie, on sort les parapluies.
""", {
        "title": "Vide-grenier du quartier des Tanneurs : inscriptions ouvertes",
        "authors": [],
        "date": None,
        "doc_type": "other",
        "organization": "Comité des fêtes des Tanneurs",
        "language": "fr",
    }),
    ("h40", "odt", """
# Do Shorter Meetings Produce Shorter Emails? Evidence From a Mid-Sized Law Office

**Siobhan Achterberg**
Independent researcher

Working paper, version 2 — 19 November 2026

## Abstract

Managers often shorten meetings to save time. This paper asks where that time goes. I use anonymised calendar and mail counts from one law office with 88 employees that cut its default meeting length from 60 to 25 minutes. Meeting hours fell by 37 percent, but the number of internal emails rose by 22 percent and their median length grew by a third. Net time saved was about 40 minutes per person per week.

## 1 Background

The idea that communication is conserved, and merely moves between channels, is old. Ogunbanjo (2018) called it the "waterbed effect". Few studies have measured both channels in the same office.

## 2 Data

Counts cover 26 weeks before and 26 weeks after the change. No message content was read.

## 3 Results

The rise in email was concentrated among people who had chaired meetings. Junior staff sent fewer messages than before.

## 4 Limitations

There is one office and no control group. The results should be read as a case study.

## Acknowledgements

I thank Pradeep Iyer for comments on an earlier draft.
""", {
        "title": "Do Shorter Meetings Produce Shorter Emails? Evidence From a Mid-Sized Law Office",
        "authors": ["Siobhan Achterberg"],
        "date": "2026-11-19",
        "doc_type": "paper",
        "organization": None,
        "language": "en",
    }),
    ("h41", "docx", """
**SARL Plomberie Castellane**
12, impasse des Cordiers – 00000 Rochebrune
SIRET : 000 000 000 00000

**Client :**
M. et Mme Delacourt-Nguema
4, chemin des Vignes
00000 Rochebrune

# Facture n° F2026-142

Date de facturation : 21 octobre 2026
Date d'intervention : 16 octobre 2026
Échéance : 20 novembre 2026

| Désignation | Quantité | P.U. HT | Total HT |
|---|---|---|---|
| Remplacement chauffe-eau 200 L | 1 | 612,00 € | 612,00 € |
| Groupe de sécurité | 1 | 38,50 € | 38,50 € |
| Main-d'œuvre | 3 h | 48,00 € | 144,00 € |
| Évacuation de l'ancien appareil | 1 | 25,00 € | 25,00 € |

| | |
|---|---|
| Total HT | 819,50 € |
| TVA 10 % | 81,95 € |
| **Total TTC** | **901,45 €** |

Acompte versé le 9 octobre : 300,00 €
**Reste à payer : 601,45 €**

Règlement par virement ou par chèque. Tout retard de paiement entraîne des pénalités au taux légal en vigueur. Pas d'escompte pour paiement anticipé.

Le chauffe-eau est garanti cinq ans, pièces uniquement. Pensez à faire vérifier le groupe de sécurité une fois par an.

Dossier suivi par Karim Lestrade.
""", {
        "title": "Facture n° F2026-142",
        "authors": ["Karim Lestrade"],
        "date": "2026-10-21",
        "doc_type": "invoice",
        "organization": "SARL Plomberie Castellane",
        "language": "fr",
    }),
    ("h42", "pdf", """
**INTERNAL MEMO**

TO: Nursing staff, Wards 3 and 4
FROM: Pharmacy Department
DATE: 2026-08-31
SUBJECT: Change of supplier for saline flushes

From next Monday we will receive pre-filled saline flushes from a different supplier. The product is the same strength and volume, but the packaging looks different.

**What changes**

| | Old | New |
|---|---|---|
| Cap colour | White | Pale blue |
| Box size | 30 | 50 |
| Storage | Any shelf | Upright, below 25 °C |

**What you need to do**

1. Use up the old stock first.
2. Do not mix old and new syringes in the same drawer.
3. Check the label every time. The pale blue cap is close to the colour of another product kept in the emergency trolley.

We have asked for the trolley product to be moved to a separate tray to avoid mix-ups. If you notice anything unusual, such as a loose cap or a cloudy solution, set the syringe aside and fill in an incident form.

Samples of the new syringe are available at the pharmacy hatch this week.

Glenbarra Community Hospital
""", {
        "title": "Change of supplier for saline flushes",
        "authors": [],
        "date": "2026-08-31",
        "doc_type": "memo",
        "organization": "Glenbarra Community Hospital",
        "language": "en",
    }),
    ("h43", "html", """
# Comunicato stampa

## Torna "Note sul Lago": otto concerti gratuiti tra luglio e agosto

La Fondazione Musicale Aldobranda Serristori presenta la dodicesima edizione della rassegna, in programma dal 4 luglio al 23 agosto nei borghi affacciati sul lago di Verzano.

Otto le serate, tutte a ingresso libero fino a esaurimento posti. Si comincia sabato 4 luglio in piazza del Porto con il quintetto di fiati della Fondazione; tra gli ospiti più attesi la pianista georgiana Nino Kapanadze e il coro giovanile di Pievelunga.

«La musica dal vivo non deve essere un lusso», afferma il direttore artistico, il maestro Corrado Bellincioni. «Per questo portiamo i musicisti dove la gente vive, non il contrario».

**Informazioni pratiche**

- Inizio dei concerti: ore 21.15
- In caso di maltempo: chiesa di San Rocco
- Battello speciale di ritorno alle 23.30

Il programma completo è disponibile presso gli uffici turistici.

Verzano, 11 giugno 2026

**Ufficio stampa**
Azzurra De Marinis
stampa@serristori.example
""", {
        "title": "Torna \"Note sul Lago\": otto concerti gratuiti tra luglio e agosto",
        "authors": ["Azzurra De Marinis"],
        "date": "2026-06-11",
        "doc_type": "press_release",
        "organization": "Fondazione Musicale Aldobranda Serristori",
        "language": "it",
    }),
    ("h44", "odt", """
# FACTURA

| Emisor | Cliente |
|---|---|
| Imprenta Hermanos Zubiaurre, S.L. | Asociación de Vecinos El Olivar |
| NIF: B00000000 | NIF: G00000000 |
| Polígono Las Eras, nave 11 | Calle de la Fuente, 5 |
| Arroyomayor | Arroyomayor |

**Número de factura:** 2026/0271
**Fecha de expedición:** 25-09-2026
**Forma de pago:** transferencia a 30 días

| Concepto | Cantidad | Precio | Importe |
|---|---|---|---|
| Carteles A3 a color, papel 150 g | 200 | 0,62 € | 124,00 € |
| Programas de fiestas, 16 páginas | 1.500 | 0,41 € | 615,00 € |
| Diseño y maquetación | 1 | 180,00 € | 180,00 € |
| Lona exterior 3 x 1 m | 2 | 54,00 € | 108,00 € |

Base imponible: 1.027,00 €
IVA 21 %: 215,67 €
**TOTAL: 1.242,67 €**

El plazo para reclamar por defectos de impresión es de siete días desde la entrega. Los archivos originales se guardan durante un año por si desean repetir el pedido.

Pasado el vencimiento, se aplicará el interés legal de demora.

¡Gracias por su confianza y felices fiestas!
""", {
        "title": "FACTURA",
        "authors": [],
        "date": "2026-09-25",
        "doc_type": "invoice",
        "organization": "Imprenta Hermanos Zubiaurre, S.L.",
        "language": "es",
    }),
    ("h45", "docx", """
# Interne Mitteilung

| | |
|---|---|
| **An:** | Alle Mitarbeitenden am Standort Lauterfeld |
| **Von:** | Dr. Friederike Obermoser, Leitung IT |
| **Datum:** | 2. Dezember 2026 |
| **Betreff:** | Umstellung auf das neue Telefonsystem |

Liebe Kolleginnen und Kollegen,

am Wochenende vom 12. auf den 13. Dezember stellen wir auf die neue Telefonanlage um. Ab Montag telefonieren Sie über Ihren Computer; die alten Tischgeräte werden abgebaut.

**Bitte beachten Sie:**

- Ihre Durchwahl bleibt gleich.
- Rufumleitungen müssen neu eingerichtet werden.
- Gespeicherte Kurzwahlen werden nicht übernommen. Notieren Sie sich wichtige Nummern.
- Ein Headset liegt spätestens am Freitag auf Ihrem Platz.

Zwischen Samstag, 14 Uhr, und Sonntag, 12 Uhr, sind wir telefonisch nicht erreichbar. Der Notdienst für Kunden läuft in dieser Zeit über das Mobiltelefon von Herrn Szabó.

Kurze Schulungen finden am 9. und 10. Dezember jeweils um 10 und um 14 Uhr im Raum Isar statt. Eine Anmeldung ist nicht nötig.

Danke für Ihre Geduld, falls am ersten Tag nicht alles rundläuft.

Kelterborn Messtechnik GmbH & Co. KG
""", {
        "title": "Umstellung auf das neue Telefonsystem",
        "authors": ["Friederike Obermoser"],
        "date": "2026-12-02",
        "doc_type": "memo",
        "organization": "Kelterborn Messtechnik GmbH & Co. KG",
        "language": "de",
    }),
    ("h46", "pdf", """
Notariskantoor Van Everdingen & Asante
Postbus 000
Dijkhuizen

Aan de erven van de heer P. Scholten
p/a Kerkpad 17
Dijkhuizen

Dijkhuizen, 13 juli 2026

Betreft: afwikkeling nalatenschap, ontbrekende stukken
Ons kenmerk: 2026.0554/KA

Geachte heer, mevrouw,

Op 25 juni hebben wij met u gesproken over de nalatenschap van uw vader. Voor de verklaring van erfrecht ontvangen wij graag nog de volgende stukken:

- een kopie van het geldige identiteitsbewijs van alle kinderen;
- het trouwboekje of een uittreksel uit het huwelijksregister;
- de laatste afschriften van de bankrekeningen;
- de WOZ-beschikking van de woning.

U kunt de stukken afgeven aan de balie of uploaden in uw persoonlijke dossier. Stuurt u ze liever niet per gewone e-mail, want dat is niet veilig genoeg.

Zodra het dossier compleet is, maken wij binnen twee weken een afspraak voor de ondertekening. De kosten bedragen € 695, zoals besproken.

Hebt u vragen, dan kunt u mij op werkdagen tussen 9.00 en 12.30 uur bereiken.

Met vriendelijke groet,

mr. Kofi Asante
notaris
""", {
        "title": "afwikkeling nalatenschap, ontbrekende stukken",
        "authors": ["Kofi Asante"],
        "date": "2026-07-13",
        "doc_type": "letter",
        "organization": "Notariskantoor Van Everdingen & Asante",
        "language": "nl",
    }),
    ("h47", "html", """
# Notice of Temporary Library Closure

The Wendover Falls Public Library will be closed from **Monday, February 16** through **Sunday, March 1, 2026** while new carpet is installed on both floors.

## Borrowed items

Nothing will be due during the closure. All loans have been extended to March 9, and no late fees will be charged. The outdoor book drop will be locked, so please hold on to your books until we reopen.

## Holds

Holds that arrive before the closure can be picked up until 5 p.m. on Saturday, February 14. Later holds will be waiting for you when we reopen.

## What is still available

- E-books and audiobooks, around the clock
- Homework help by phone, weekdays 3–6 p.m.
- Story time, which moves to the fire hall on Wednesdays at 10 a.m.

We know two weeks is a long time without a library. The old carpet dates from 1987 and has earned its rest.

Questions may be directed to the circulation desk.

Posted January 23, 2026

Anneliese Whitehorse
Library Director
""", {
        "title": "Notice of Temporary Library Closure",
        "authors": ["Anneliese Whitehorse"],
        "date": "2026-01-23",
        "doc_type": "other",
        "organization": "Wendover Falls Public Library",
        "language": "en",
    }),
    ("h48", "odt", """
**Cooperativa Agrícola Vale do Curimatá**

# MEMORANDO INTERNO Nº 18/2026

**De:** Otávio Brandalise – Gerência de Logística
**Para:** Encarregados dos armazéns 1, 2 e 3
**Data:** 05/03/2026
**Assunto:** Novas regras para recebimento de caminhões

Prezados,

Com o início da colheita, o movimento no pátio deve dobrar nas próximas semanas. Para evitar filas na estrada, a partir de segunda-feira valem as seguintes regras:

1. O caminhão só entra com agendamento feito até as 18h do dia anterior.
2. A tolerância de atraso é de 40 minutos. Depois disso, o motorista volta para o fim da fila.
3. A amostra de umidade será retirada antes da pesagem, e não depois.
4. É proibida a presença de crianças no pátio, mesmo dentro da cabine.

O armazém 2 ficará reservado para soja até o fim de abril. O milho deve ser encaminhado ao armazém 3.

Peço que cada encarregado converse com sua equipe ainda esta semana e afixe este memorando na portaria. Sugestões e reclamações dos cooperados devem ser anotadas no livro de ocorrências.

Conto com a colaboração de todos.

Atenciosamente,

Otávio Brandalise
""", {
        "title": "Novas regras para recebimento de caminhões",
        "authors": ["Otávio Brandalise"],
        "date": "2026-03-05",
        "doc_type": "memo",
        "organization": "Cooperativa Agrícola Vale do Curimatá",
        "language": "pt",
    }),
]
