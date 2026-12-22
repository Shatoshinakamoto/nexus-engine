"""NTI-149 held-out set 5: 48 hand-written documents (fictional people and organisations), the gate set for the
front-matter authors follow-up after the failed NTI-145 gate.

Purpose
    Written 2026-12-22 and committed BEFORE any NTI-149 code or prompt change and before any run on it. Sets 1 to 4
    are spent (their misses drove earlier changes) and serve as development data only. The gate runs on this set once
    for the chosen candidate; its misses are never used to choose wording or rules for a re-run on the same set.

Layouts
    The same families as sets 3 and 4 (press releases, memos, letters, reports, minutes, policies, newsletters,
    invoices, papers, manuals; en, de, fr, es, it, nl, pt; 12 documents in each of docx, odt, pdf, html), with people
    in every role: writers, signers, contacts, recipients, attendees, quoted and merely mentioned people, and
    documents whose only "sender" is a team or a mailbox.

Truth conventions (unchanged from heldout4.py)
    title         the heading or subject line as written; when the heading only names the kind of document ("Press
                  release", "Memo") and a headline or subject line follows, that headline or subject
    authors       people who wrote, signed, issued, approved or are the named contact, WITHOUT honorifics, degrees or
                  roles; never a company, department or mailbox, never people quoted, addressed or attending; [] if none
    date          the document's own date (ISO), None if it has none
    doc_type      memo, letter, report, invoice, minutes, paper, press_release, policy, manual, other (newsletters,
                  bulletins and notices are "other")
    organization  the issuing organisation, name only, None if none
    language      ISO 639-1

Security
    Static data only: no code runs beyond building the list, no real people, addresses or contact details (CWE-359).
"""

DOCS = [
("e01", "docx", """# Press release

**Marlpit Buses adds night services on three routes**

Derby, 9 January 2025

Marlpit Buses will run hourly night services on routes 4, 11 and 26 from 1 February.

"Shift workers asked for this for years," said operations director Hugh Castellan.

For press enquiries, contact Ifeoma Lindqvist at Marlpit Buses.
""", {"title":"Marlpit Buses adds night services on three routes","authors":["Ifeoma Lindqvist"],"date":"2025-01-09","doc_type":"press_release","organization":"Marlpit Buses","language":"en"}),
("e02", "odt", """# Memorandum

**To:** All drivers
**From:** Mr Desmond Achterberg, Fleet Manager
**Date:** 18 February 2025
**Subject:** Tyre checks before each shift

Check all four tyres and sign the sheet before leaving the depot.

Harrowgate Couriers
""", {"title":"Tyre checks before each shift","authors":["Desmond Achterberg"],"date":"2025-02-18","doc_type":"memo","organization":"Harrowgate Couriers","language":"en"}),
("e03", "pdf", """# Pressemitteilung

**Stadtbibliothek Sonnenfeld verlängert die Öffnungszeiten**

Sonnenfeld, 3. März 2025

Die Stadtbibliothek Sonnenfeld öffnet ab April auch am Sonntag.

Ansprechpartner für die Presse: Herr Konrad Wiesinger, Stadtbibliothek Sonnenfeld
""", {"title":"Stadtbibliothek Sonnenfeld verlängert die Öffnungszeiten","authors":["Konrad Wiesinger"],"date":"2025-03-03","doc_type":"press_release","organization":"Stadtbibliothek Sonnenfeld","language":"de"}),
("e04", "html", """**Wexcombe Veterinary Practice**
5 Market Hill

27 March 2025

Dear Mrs Oyelowo,

# Re: Vaccination reminder for Biscuit

Biscuit is due a booster this month. Please ring us to book a time.

Kind regards,

Dr Rowena Thistlewood
Veterinary Surgeon
""", {"title":"Re: Vaccination reminder for Biscuit","authors":["Rowena Thistlewood"],"date":"2025-03-27","doc_type":"letter","organization":"Wexcombe Veterinary Practice","language":"en"}),
("e05", "docx", """# Communiqué de presse

**La Maison Carrel présente sa collection de céramiques d'été**

Limoges, le 22 avril 2025

La Maison Carrel présente douze nouvelles pièces à partir du 2 mai.

Relations presse : Mme Aurélie Vasseur, Maison Carrel
""", {"title":"La Maison Carrel présente sa collection de céramiques d'été","authors":["Aurélie Vasseur"],"date":"2025-04-22","doc_type":"press_release","organization":"Maison Carrel","language":"fr"}),
("e06", "odt", """# Minutes: allotment committee

Pipers Field Allotments
Date: 7 May 2025

Present: Norah Baptiste (chair), Ewan Strathmore, Li Na Zhou

Apologies: Kofi Mensah

Minute-taker: Li Na Zhou

The committee agreed to buy a second water tank.
""", {"title":"Minutes: allotment committee","authors":["Li Na Zhou"],"date":"2025-05-07","doc_type":"minutes","organization":"Pipers Field Allotments","language":"en"}),
("e07", "pdf", """# Informe anual: biblioteca escolar

Colegio San Telmo
Fecha: 16 de junio de 2025

Autora: Dña. Beatriz Sandoval, bibliotecaria

Se prestaron 3.412 libros, un doce por ciento más que el curso anterior.
""", {"title":"Informe anual: biblioteca escolar","authors":["Beatriz Sandoval"],"date":"2025-06-16","doc_type":"report","organization":"Colegio San Telmo","language":"es"}),
("e08", "html", """# Press release

**Quarrendon Leisure Centre reopens its pool**

1 July 2025

Quarrendon Leisure Centre reopens its main pool on 12 July after a new roof was fitted.

For more details email hello@quarrendonleisure.example.
""", {"title":"Quarrendon Leisure Centre reopens its pool","authors":[],"date":"2025-07-01","doc_type":"press_release","organization":"Quarrendon Leisure Centre","language":"en"}),
("e09", "docx", """# Memo: stock count

Date: 14 July 2025

The annual stock count is on Sunday 27 July. The shop opens at noon that day.

Cheers,

Tamsin Okereke
Store Manager, Bellweather Hardware
""", {"title":"Memo: stock count","authors":["Tamsin Okereke"],"date":"2025-07-14","doc_type":"memo","organization":"Bellweather Hardware","language":"en"}),
("e10", "odt", """# Comunicato stampa

**Il Museo della Seta inaugura una sala dedicata ai telai**

Como, 5 agosto 2025

Il Museo della Seta inaugura il 20 agosto una sala con sei telai restaurati.

Contatti per la stampa: Dott.ssa Federica Lombardini, Museo della Seta
""", {"title":"Il Museo della Seta inaugura una sala dedicata ai telai","authors":["Federica Lombardini"],"date":"2025-08-05","doc_type":"press_release","organization":"Museo della Seta","language":"it"}),
("e11", "pdf", """# Report: Damp survey, 14 Tanner Row

Prepared for Mr and Mrs Ellory
Date: 29 August 2025

Surveyor: Ms Philippa Hargreave, Chartered Surveyor, Stonecroft Surveys

Rising damp was found in the rear wall. A new damp course is advised.
""", {"title":"Report: Damp survey, 14 Tanner Row","authors":["Philippa Hargreave"],"date":"2025-08-29","doc_type":"report","organization":"Stonecroft Surveys","language":"en"}),
("e12", "html", """# Policy: visitors on site

Brackenhurst Foundry
Effective: 1 September 2025

Every visitor signs in at the gatehouse and wears a yellow vest.

Authorised by Mr Callum Jessop, Managing Director
""", {"title":"Policy: visitors on site","authors":["Callum Jessop"],"date":"2025-09-01","doc_type":"policy","organization":"Brackenhurst Foundry","language":"en"}),
("e13", "docx", """**Zahnarztpraxis Dr. Mertens**
Lindenallee 3, Kassel

Kassel, 11. September 2025

Sehr geehrter Herr Yildiz,

# Betreff: Ihr Kontrolltermin

Ihr nächster Kontrolltermin ist am 6. Oktober um 14 Uhr.

Mit freundlichen Grüßen

Dr. Henrike Mertens
""", {"title":"Betreff: Ihr Kontrolltermin","authors":["Henrike Mertens"],"date":"2025-09-11","doc_type":"letter","organization":"Zahnarztpraxis Dr. Mertens","language":"de"}),
("e14", "odt", """# Press release

**Saltmarsh Coffee Roasters opens a training school**

Bristol, 24 September 2025

Saltmarsh Coffee Roasters opens a barista school in its old warehouse on 6 October.

Press contacts: Leonie Abara and Fraser McKinnell, Saltmarsh Coffee Roasters
""", {"title":"Saltmarsh Coffee Roasters opens a training school","authors":["Leonie Abara","Fraser McKinnell"],"date":"2025-09-24","doc_type":"press_release","organization":"Saltmarsh Coffee Roasters","language":"en"}),
("e15", "pdf", """# Site diary

Date: 8 October 2025

The concrete for the east footing was poured at 10:30. Rain stopped work at 15:00.

Entry by Stellan Voronin, site foreman
Kestrelgate Construction
""", {"title":"Site diary","authors":["Stellan Voronin"],"date":"2025-10-08","doc_type":"other","organization":"Kestrelgate Construction","language":"en"}),
("e16", "html", """# Persbericht

**Zwembad De Meerkoet krijgt een buitenbad**

Leiden, 16 oktober 2025

Zwembad De Meerkoet opent volgend voorjaar een verwarmd buitenbad.

Voor vragen van de pers: de heer Joost Hoekstra, Zwembad De Meerkoet
""", {"title":"Zwembad De Meerkoet krijgt een buitenbad","authors":["Joost Hoekstra"],"date":"2025-10-16","doc_type":"press_release","organization":"Zwembad De Meerkoet","language":"nl"}),
("e17", "docx", """# Measuring tyre wear with roadside cameras

Oluwaseun Adebayo and Ingrid Fjeldstad
Department of Transport Engineering, Holmfirth University

Published: 3 November 2025

## Abstract

We estimate tread depth from roadside images of 2,100 lorries.
""", {"title":"Measuring tyre wear with roadside cameras","authors":["Oluwaseun Adebayo","Ingrid Fjeldstad"],"date":"2025-11-03","doc_type":"paper","organization":"Holmfirth University","language":"en"}),
("e18", "odt", """# Memo: lab coat laundry

From: Dr. Cecily Arkwright
To: All research staff
Date: 19 November 2025

Lab coats are collected on Tuesdays from now on. Speak to Jonah Pell if yours goes missing.
""", {"title":"Memo: lab coat laundry","authors":["Cecily Arkwright"],"date":"2025-11-19","doc_type":"memo","organization":None,"language":"en"}),
("e19", "pdf", """# Press release

**Fallowmere Wildlife Trust buys forty hectares of fen**

Ely, 4 December 2025

Fallowmere Wildlife Trust has bought forty hectares of fen beside its reserve.

Reserve warden Bryony Lascelles said bitterns were already nesting nearby.

Press office:
Mr. Tobias Renshaw
Fallowmere Wildlife Trust
""", {"title":"Fallowmere Wildlife Trust buys forty hectares of fen","authors":["Tobias Renshaw"],"date":"2025-12-04","doc_type":"press_release","organization":"Fallowmere Wildlife Trust","language":"en"}),
("e20", "html", """# Invoice 3308

Ivel Valley Joinery
Unit 4, Mill Park

Invoice date: 10 January 2025

| Item | Amount |
|---|---|
| Oak door, fitted | 715.00 |

Please pay within 14 days.
""", {"title":"Invoice 3308","authors":[],"date":"2025-01-10","doc_type":"invoice","organization":"Ivel Valley Joinery","language":"en"}),
("e21", "docx", """# Comunicado de imprensa

**A Padaria Moinho Velho abre uma segunda loja em Braga**

Braga, 6 de fevereiro de 2025

A Padaria Moinho Velho abre no dia 1 de março uma segunda loja na Rua do Souto.

Assessoria de imprensa: Dr. Rui Carvalhal, Padaria Moinho Velho
""", {"title":"A Padaria Moinho Velho abre uma segunda loja em Braga","authors":["Rui Carvalhal"],"date":"2025-02-06","doc_type":"press_release","organization":"Padaria Moinho Velho","language":"pt"}),
("e22", "odt", """# Newsletter

**Winter news from the Oxbow Rowing Club**

12 February 2025

The boathouse roof is fixed at last. Training restarts on the first Saturday of March.

Put together by Magnus Oyelade, club captain, Oxbow Rowing Club
""", {"title":"Winter news from the Oxbow Rowing Club","authors":["Magnus Oyelade"],"date":"2025-02-12","doc_type":"other","organization":"Oxbow Rowing Club","language":"en"}),
("e23", "pdf", """# Note de service

**Objet : Fermeture du parking nord**

Date : 4 mars 2025

Le parking nord sera fermé du 10 au 14 mars pour travaux.

Le responsable des services généraux,
M. Thierry Blanchard
Hôpital Saint-Roch
""", {"title":"Fermeture du parking nord","authors":["Thierry Blanchard"],"date":"2025-03-04","doc_type":"memo","organization":"Hôpital Saint-Roch","language":"fr"}),
("e24", "html", """# Annual report: school meals

Written by Abena Darkwah and Julian Pethick
Thornley Academy Trust

Date: 28 March 2025

The kitchens served 412,000 meals. Food waste fell by a fifth.
""", {"title":"Annual report: school meals","authors":["Abena Darkwah","Julian Pethick"],"date":"2025-03-28","doc_type":"report","organization":"Thornley Academy Trust","language":"en"}),
("e25", "docx", """# Press release

**Dunwick Harbour Board bans jet skis inside the breakwater**

Dunwick, 15 April 2025

Dunwick Harbour Board will ban jet skis inside the breakwater from 1 May.

Statement issued by Captain Morag Sutherland, Harbour Master
Dunwick Harbour Board
""", {"title":"Dunwick Harbour Board bans jet skis inside the breakwater","authors":["Morag Sutherland"],"date":"2025-04-15","doc_type":"press_release","organization":"Dunwick Harbour Board","language":"en"}),
("e26", "odt", """# Protokoll: Vorstandssitzung

Sportverein Rot-Weiß Halden
Datum: 29. April 2025

Teilnehmer: Gerda Paulsen (Vorsitzende), Ahmet Korkmaz, Jörg Tiedemann

Protokollantin: Gerda Paulsen

Der Vorstand beschließt den Kauf neuer Tornetze.
""", {"title":"Protokoll: Vorstandssitzung","authors":["Gerda Paulsen"],"date":"2025-04-29","doc_type":"minutes","organization":"Sportverein Rot-Weiß Halden","language":"de"}),
("e27", "pdf", """# Operating instructions: G40 garden shredder

Petherton Tools
Issue date: 13 May 2025

Wear eye protection. Never push branches in by hand.

Switch off and unplug before clearing a blockage.
""", {"title":"Operating instructions: G40 garden shredder","authors":[],"date":"2025-05-13","doc_type":"manual","organization":"Petherton Tools","language":"en"}),
("e28", "html", """# Memorandum

**Subject: Expense claims deadline**

Date: 30 May 2025

Claims for May must reach Finance by 6 June.

Thank you,
Mrs Oksana Halloway, Finance Controller
Wrenfield Publishing
""", {"title":"Expense claims deadline","authors":["Oksana Halloway"],"date":"2025-05-30","doc_type":"memo","organization":"Wrenfield Publishing","language":"en"}),
("e29", "docx", """# Nota de prensa

**La Orquesta de Cámara de Tarifa abre su temporada con Haydn**

Tarifa, 9 de junio de 2025

La Orquesta de Cámara de Tarifa abre su temporada el 27 de junio con dos sinfonías de Haydn.

Más información: Sra. Remedios Albarracín, Orquesta de Cámara de Tarifa
""", {"title":"La Orquesta de Cámara de Tarifa abre su temporada con Haydn","authors":["Remedios Albarracín"],"date":"2025-06-09","doc_type":"press_release","organization":"Orquesta de Cámara de Tarifa","language":"es"}),
("e30", "odt", """**Castlerigg Windows Ltd**
18 Quarry Lane

23 June 2025

Dear Mr Abernethy,

# Re: Warranty claim for the bay window

We will replace the misted unit free of charge on 8 July.

Yours sincerely,

Bronwen Achebe
Aftercare Team Leader
""", {"title":"Re: Warranty claim for the bay window","authors":["Bronwen Achebe"],"date":"2025-06-23","doc_type":"letter","organization":"Castlerigg Windows Ltd","language":"en"}),
("e31", "pdf", """# Press release

**Hobbs Lane Dairy switches to glass bottles**

Taunton, 7 July 2025

Hobbs Lane Dairy will deliver all its milk in glass bottles from September.

Contact: Raphael Okonedo (Sales Director), Hobbs Lane Dairy
""", {"title":"Hobbs Lane Dairy switches to glass bottles","authors":["Raphael Okonedo"],"date":"2025-07-07","doc_type":"press_release","organization":"Hobbs Lane Dairy","language":"en"}),
("e32", "html", """# Relazione: manutenzione dell'impianto di irrigazione

Consorzio Agrario del Brenta
Data: 21 luglio 2025

Redatta dal Geom. Alessio Trevisan

Tre valvole sono state sostituite e la pressione è tornata regolare.
""", {"title":"Relazione: manutenzione dell'impianto di irrigazione","authors":["Alessio Trevisan"],"date":"2025-07-21","doc_type":"report","organization":"Consorzio Agrario del Brenta","language":"it"}),
("e33", "docx", """# Meeting notes: summer fair planning

Date: 4 August 2025

Attendees: Delphine Moreau, Sandeep Ahluwalia, Kirsty Baxendale

Notes written up by Kirsty Baxendale

Decision: the fair moves to the school field if it rains.
""", {"title":"Meeting notes: summer fair planning","authors":["Kirsty Baxendale"],"date":"2025-08-04","doc_type":"minutes","organization":None,"language":"en"}),
("e34", "odt", """# Pressemitteilung

**Brauerei Falkenstein füllt ihr erstes alkoholfreies Weizen ab**

Regensburg, 19. August 2025

Die Brauerei Falkenstein bringt im September ein alkoholfreies Weizenbier auf den Markt.

Pressestelle:
Frau Annegret Schuster
Brauerei Falkenstein GmbH
""", {"title":"Brauerei Falkenstein füllt ihr erstes alkoholfreies Weizen ab","authors":["Annegret Schuster"],"date":"2025-08-19","doc_type":"press_release","organization":"Brauerei Falkenstein GmbH","language":"de"}),
("e35", "pdf", """# Notice: road closure, Abbey Street

Wolverley Town Council
Issued: 2 September 2025

Abbey Street is closed to traffic on 13 September for the autumn market.

Issued by the Highways team
""", {"title":"Notice: road closure, Abbey Street","authors":[],"date":"2025-09-02","doc_type":"other","organization":"Wolverley Town Council","language":"en"}),
("e36", "html", """# Memo: timetable changes

From: Gwilym Parry (Deputy Head)
To: Teaching staff, Ysgol Bryn Coed
Date: 17 September 2025

Period 5 starts ten minutes earlier from Monday. See Marianne Dufour for the new room list.
""", {"title":"Memo: timetable changes","authors":["Gwilym Parry"],"date":"2025-09-17","doc_type":"memo","organization":"Ysgol Bryn Coed","language":"en"}),
("e37", "docx", """# Beleid: gebruik van de bedrijfsbus

Kwekerij Groenhart
Datum: 1 oktober 2025

De bedrijfsbus wordt alleen gebruikt voor leveringen.

Goedgekeurd door mevrouw Femke Dijkstra, directeur
""", {"title":"Beleid: gebruik van de bedrijfsbus","authors":["Femke Dijkstra"],"date":"2025-10-01","doc_type":"policy","organization":"Kwekerij Groenhart","language":"nl"}),
("e38", "odt", """# Technical note: Frost damage in young vines

By Prof. Lucinda Marchetti and Dr. Owain Tregellas

Centre for Cool Climate Viticulture
14 October 2025

## Summary

A frost of minus three degrees killed a third of the buds on unprotected rows.
""", {"title":"Technical note: Frost damage in young vines","authors":["Lucinda Marchetti","Owain Tregellas"],"date":"2025-10-14","doc_type":"paper","organization":"Centre for Cool Climate Viticulture","language":"en"}),
("e39", "pdf", """**Cabinet Delorme & Associés**
4 place du Marché, Dijon

Dijon, le 30 octobre 2025

Monsieur Fabre,

# Objet : Renouvellement de votre bail

Votre bail arrive à échéance le 31 décembre. Nous vous proposons de le renouveler pour trois ans.

Veuillez agréer, Monsieur, l'expression de nos salutations distinguées.

Maître Capucine Delorme
""", {"title":"Objet : Renouvellement de votre bail","authors":["Capucine Delorme"],"date":"2025-10-30","doc_type":"letter","organization":"Cabinet Delorme & Associés","language":"fr"}),
("e40", "html", """# Press release

**Greywell Toys withdraws a wooden rattle from sale**

Stroud, 11 November 2025

Greywell Toys has withdrawn its beech rattle because a bead can come loose.

"We would rather be too careful," said owner Hester Greywell.

Customers and journalists can reach Nikhil Sundaram, Product Safety Lead, Greywell Toys Ltd
""", {"title":"Greywell Toys withdraws a wooden rattle from sale","authors":["Nikhil Sundaram"],"date":"2025-11-11","doc_type":"press_release","organization":"Greywell Toys Ltd","language":"en"}),
("e41", "docx", """# Accident report: slip in the cold store

Date of report: 26 November 2025

A picker slipped on ice by door 3 and bruised an elbow. The floor heater had failed.

Completed by: Ms. Yolanda Petrakis, Health and Safety Officer
Location: Northwick Frozen Foods
""", {"title":"Accident report: slip in the cold store","authors":["Yolanda Petrakis"],"date":"2025-11-26","doc_type":"report","organization":"Northwick Frozen Foods","language":"en"}),
("e42", "odt", """# Acta: reunión del claustro

Instituto Río Záncara
Fecha: 10 de diciembre de 2025

Asistentes: Amparo Beltrán (directora), Ignacio Robledo, Nuria Castaño

Levanta acta: Ignacio Robledo

Se acuerda adelantar los exámenes de enero una semana.
""", {"title":"Acta: reunión del claustro","authors":["Ignacio Robledo"],"date":"2025-12-10","doc_type":"minutes","organization":"Instituto Río Záncara","language":"es"}),
("e43", "pdf", """# Memo

**To:** Shop managers
**From:** Lady Venetia Ashcombe
**Cc:** Rupert Vane
**Date:** 15 January 2025
**Subject:** Spring window displays

New displays go up in the week of 3 February.

Ashcombe & Vane Florists
""", {"title":"Spring window displays","authors":["Venetia Ashcombe"],"date":"2025-01-15","doc_type":"memo","organization":"Ashcombe & Vane Florists","language":"en"}),
("e44", "html", """# Comunicato stampa

**La Corale San Giusto canta per il restauro dell'organo**

Trieste, 20 febbraio 2025

La Corale San Giusto terrà un concerto il 15 marzo per finanziare il restauro dell'organo.

Informazioni: Sig. Matteo Furlan, Corale San Giusto
""", {"title":"La Corale San Giusto canta per il restauro dell'organo","authors":["Matteo Furlan"],"date":"2025-02-20","doc_type":"press_release","organization":"Corale San Giusto","language":"it"}),
("e45", "docx", """# Parish bulletin 22

St Oswin's Church
9 March 2025

The spring clean of the churchyard is on Saturday at ten. Bring gloves.

With every blessing,

The Reverend Dorothea Makepeace, Vicar
""", {"title":"Parish bulletin 22","authors":["Dorothea Makepeace"],"date":"2025-03-09","doc_type":"other","organization":"St Oswin's Church","language":"en"}),
("e46", "odt", """# Press release

**Haverstock Archive puts ten thousand letters online**

Haverstock, 2 April 2025

Haverstock Archive has put ten thousand letters from the old mill online.

Notes to editors: interviews can be arranged through the archivist, Dr. Emeka Blackwood, at Haverstock Archive.
""", {"title":"Haverstock Archive puts ten thousand letters online","authors":["Emeka Blackwood"],"date":"2025-04-02","doc_type":"press_release","organization":"Haverstock Archive","language":"en"}),
("e47", "pdf", """# Test certificate: fire extinguishers

Emberline Fire Safety Ltd
Customer: Pinfold Village Hall

Tested on 24 April 2025

All six extinguishers passed. The one in the kitchen is due for replacement next year.

Engineer: Sorcha Whitcombe
Signed: S. Whitcombe
""", {"title":"Test certificate: fire extinguishers","authors":["Sorcha Whitcombe"],"date":"2025-04-24","doc_type":"report","organization":"Emberline Fire Safety Ltd","language":"en"}),
("e48", "html", """# Rechnung 2025-204

Gartenbau Lindqvist
Rechnungsdatum: 19. Mai 2025

| Leistung | Betrag |
|---|---|
| Heckenschnitt | 380,00 |

Sachbearbeiter: Malte Lindqvist
""", {"title":"Rechnung 2025-204","authors":["Malte Lindqvist"],"date":"2025-05-19","doc_type":"invoice","organization":"Gartenbau Lindqvist","language":"de"}),
]
