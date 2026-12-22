"""NTI-145 held-out set 4: 48 hand-written documents (fictional people and organisations), the gate set for the
front-matter author fixes that followed the failed NTI-113 gate.

Purpose
    Written 2026-12-22 and committed BEFORE any NTI-145 code or prompt change and before any run on it. Sets 1, 2 and
    3 are spent (their misses drove earlier changes) and serve as development data only. The gate runs on this set
    once per committed candidate; its misses are never used to choose wording for a re-run on the same set.

Layouts
    The same families as set 3 (press releases, memos, letters, reports, minutes, policies, newsletters, invoices,
    papers, manuals; en, de, fr, es, it, nl, pt; 12 documents in each of docx, odt, pdf, html), including cases that
    must NOT produce an author: mailboxes, departments, quoted people, recipients and attendees.

Truth conventions (unchanged from heldout2.py and heldout3.py)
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
("d01", "docx", """# Press release

**Silverbeck Railways restores the Sunday service**

York, 4 February 2025

Silverbeck Railways will run hourly Sunday trains again from 2 March.

"Passengers told us how much they missed it," said managing director Orla Finnegan.

Press contact:
Callum Reid
Silverbeck Railways
""", {"title":"Silverbeck Railways restores the Sunday service","authors":["Callum Reid"],"date":"2025-02-04","doc_type":"press_release","organization":"Silverbeck Railways","language":"en"}),
("d02", "odt", """# Memo

**To:** Warehouse team
**From:** Mrs Beatrice Lang, Logistics Manager
**Date:** 11 March 2025
**Subject:** New pallet labels

Orange labels replace the yellow ones from 17 March.

Copperfield Foods
""", {"title":"New pallet labels","authors":["Beatrice Lang"],"date":"2025-03-11","doc_type":"memo","organization":"Copperfield Foods","language":"en"}),
("d03", "pdf", """# Pressemitteilung

**Museum Altwasser zeigt Fotografien aus dem Hafen**

Bremen, 7. April 2025

Das Museum Altwasser zeigt ab dem 3. Mai achtzig Fotografien aus dem alten Hafen.

Rückfragen an: Dr. Friederike Lohmann, Museum Altwasser
""", {"title":"Museum Altwasser zeigt Fotografien aus dem Hafen","authors":["Friederike Lohmann"],"date":"2025-04-07","doc_type":"press_release","organization":"Museum Altwasser","language":"de"}),
("d04", "html", """**Hollowell Solicitors**
22 Castle Street

15 May 2025

Dear Ms Adeyemi,

# Re: Transfer of 8 Orchard Rise

We have received the signed contract and expect to complete on 30 May.

Yours sincerely,

Dr Imogen Clarke
Partner
""", {"title":"Re: Transfer of 8 Orchard Rise","authors":["Imogen Clarke"],"date":"2025-05-15","doc_type":"letter","organization":"Hollowell Solicitors","language":"en"}),
("d05", "docx", """# Communiqué de presse

**La Coopérative du Vercors lance un fromage affiné neuf mois**

Grenoble, le 14 janvier 2025

La Coopérative du Vercors lance un fromage affiné neuf mois, en vente dès février.

Contact presse : M. Étienne Garnier, La Coopérative du Vercors
""", {"title":"La Coopérative du Vercors lance un fromage affiné neuf mois","authors":["Étienne Garnier"],"date":"2025-01-14","doc_type":"press_release","organization":"La Coopérative du Vercors","language":"fr"}),
("d06", "odt", """# Minutes: safety committee

Tanfield Quarries
Date: 9 June 2025

Present: Gordon Pike (chair), Meera Nair, Stuart Bell

Minutes taken by Meera Nair, Safety Adviser

The committee agreed to replace the harnesses in July.
""", {"title":"Minutes: safety committee","authors":["Meera Nair"],"date":"2025-06-09","doc_type":"minutes","organization":"Tanfield Quarries","language":"en"}),
("d07", "pdf", """# Informe trimestral: consumo de agua

Comunidad de Regantes del Alto Sil
Fecha: 22 de abril de 2025

Redactado por: Dra. Lucía Barreiro, Responsable Técnica

El consumo bajó un ocho por ciento respecto al trimestre anterior.
""", {"title":"Informe trimestral: consumo de agua","authors":["Lucía Barreiro"],"date":"2025-04-22","doc_type":"report","organization":"Comunidad de Regantes del Alto Sil","language":"es"}),
("d08", "html", """# Press release

**Bramley Theatre cuts ticket prices for under-25s**

3 September 2025

Bramley Theatre will sell every seat at ten pounds to people under 25 this season.

Media enquiries to press@bramleytheatre.example or the box office.
""", {"title":"Bramley Theatre cuts ticket prices for under-25s","authors":[],"date":"2025-09-03","doc_type":"press_release","organization":"Bramley Theatre","language":"en"}),
("d09", "docx", """# Memo: parking permits

Date: 20 August 2025

Old permits stop working on 1 September. Collect the new one from reception.

Many thanks,

Patrick Oyelaran
Facilities, Stonebridge College
""", {"title":"Memo: parking permits","authors":["Patrick Oyelaran"],"date":"2025-08-20","doc_type":"memo","organization":"Stonebridge College","language":"en"}),
("d10", "odt", """# Comunicato stampa

**La Cantina Valdoro apre le porte ai visitatori**

Asti, 12 settembre 2025

La Cantina Valdoro organizza visite guidate ogni sabato di ottobre.

Ufficio stampa: Dott. Paolo Serafini, Cantina Valdoro
""", {"title":"La Cantina Valdoro apre le porte ai visitatori","authors":["Paolo Serafini"],"date":"2025-09-12","doc_type":"press_release","organization":"Cantina Valdoro","language":"it"}),
("d11", "pdf", """# Report: Bat survey, Hangman's Wood

Prepared for Westmere District Council
Date: 18 July 2025

Author: Dr Fergus Mackay, Senior Ecologist, Tarn Ecology

Four species were recorded over six evenings.
""", {"title":"Report: Bat survey, Hangman's Wood","authors":["Fergus Mackay"],"date":"2025-07-18","doc_type":"report","organization":"Tarn Ecology","language":"en"}),
("d12", "html", """# Policy: lone working

Oakhurst Care Homes
Effective: 1 April 2025

Staff working alone must check in by phone every two hours.

Approved by Ms Danielle Foster, Director of Care
""", {"title":"Policy: lone working","authors":["Danielle Foster"],"date":"2025-04-01","doc_type":"policy","organization":"Oakhurst Care Homes","language":"en"}),
("d13", "docx", """**Autohaus Rieger GmbH**
Industriestraße 8, Ulm

Ulm, 26. Februar 2025

Sehr geehrte Frau Albrecht,

# Betreff: Rückruf Ihres Fahrzeugs

bitte bringen Sie Ihr Fahrzeug bis zum 31. März in unsere Werkstatt.

Mit freundlichen Grüßen

i. A. Thorsten Vogel
Kundendienst
""", {"title":"Betreff: Rückruf Ihres Fahrzeugs","authors":["Thorsten Vogel"],"date":"2025-02-26","doc_type":"letter","organization":"Autohaus Rieger GmbH","language":"de"}),
("d14", "odt", """# Press release

**Larkspur Energy finishes its hundredth solar roof**

Exeter, 28 May 2025

Larkspur Energy has finished its hundredth community solar roof.

For interviews please call Naomi Brandt or Declan Hurst at Larkspur Energy.
""", {"title":"Larkspur Energy finishes its hundredth solar roof","authors":["Naomi Brandt","Declan Hurst"],"date":"2025-05-28","doc_type":"press_release","organization":"Larkspur Energy","language":"en"}),
("d15", "pdf", """# Shift handover notes

Date: 2 October 2025

Pump 3 was restarted at 04:10. Watch the pressure on line B.

Handed over by Viktor Halloran, night shift lead
Redcliffe Water
""", {"title":"Shift handover notes","authors":["Viktor Halloran"],"date":"2025-10-02","doc_type":"other","organization":"Redcliffe Water","language":"en"}),
("d16", "html", """# Persbericht

**Bibliotheek De Linde opent een leescafé**

Zwolle, 8 mei 2025

Bibliotheek De Linde opent op 24 mei een leescafé op de begane grond.

Perscontact: mevrouw Anouk de Wit, Bibliotheek De Linde
""", {"title":"Bibliotheek De Linde opent een leescafé","authors":["Anouk de Wit"],"date":"2025-05-08","doc_type":"press_release","organization":"Bibliotheek De Linde","language":"nl"}),
("d17", "docx", """# Low-temperature curing of flax composites

Marguerite Olsen, Hideo Tanabe and Ruth Calder
School of Materials, Avonmouth University

Published: 14 November 2025

## Abstract

We cure flax fibre panels at 60 degrees and test their stiffness.
""", {"title":"Low-temperature curing of flax composites","authors":["Marguerite Olsen","Hideo Tanabe","Ruth Calder"],"date":"2025-11-14","doc_type":"paper","organization":"Avonmouth University","language":"en"}),
("d18", "odt", """# Memo: canteen closure

From: Prof. Leopold Strand
To: All members of the department
Date: 16 January 2025

The canteen is closed from 20 to 24 January while the floor is repaired.
""", {"title":"Memo: canteen closure","authors":["Leopold Strand"],"date":"2025-01-16","doc_type":"memo","organization":None,"language":"en"}),
("d19", "pdf", """# Press release

**Kingsmere Zoo welcomes a pair of red pandas**

Kingsmere, 21 July 2025

Two red pandas arrived at Kingsmere Zoo this morning.

Keeper Josh Tilney said they had already found the climbing frame.

Contact for journalists:
Ms. Bridget Akande
Communications Officer, Kingsmere Zoo
""", {"title":"Kingsmere Zoo welcomes a pair of red pandas","authors":["Bridget Akande"],"date":"2025-07-21","doc_type":"press_release","organization":"Kingsmere Zoo","language":"en"}),
("d20", "html", """# Invoice 7731

Tern Bay Boatyard
Harbour Road

Invoice date: 5 August 2025

| Item | Amount |
|---|---|
| Hull repaint | 640.00 |

Payment is due within 30 days.
""", {"title":"Invoice 7731","authors":[],"date":"2025-08-05","doc_type":"invoice","organization":"Tern Bay Boatyard","language":"en"}),
("d21", "docx", """# Comunicado de imprensa

**A Livraria Atlântica inaugura uma sala de leitura**

Lisboa, 3 de março de 2025

A Livraria Atlântica inaugura no dia 15 de março uma sala de leitura gratuita.

Contacto: Dra. Inês Falcão, Livraria Atlântica
""", {"title":"A Livraria Atlântica inaugura uma sala de leitura","authors":["Inês Falcão"],"date":"2025-03-03","doc_type":"press_release","organization":"Livraria Atlântica","language":"pt"}),
("d22", "odt", """# Newsletter

**Autumn at the Fernhill Community Garden**

19 September 2025

The apple harvest starts on Saturday. Bring a basket and strong shoes.

Edited by Sylvia Rourke, volunteer coordinator, Fernhill Community Garden
""", {"title":"Autumn at the Fernhill Community Garden","authors":["Sylvia Rourke"],"date":"2025-09-19","doc_type":"other","organization":"Fernhill Community Garden","language":"en"}),
("d23", "pdf", """# Note de service

**Objet : Nouveaux horaires d'ouverture**

Date : 6 juin 2025

L'accueil ouvre à 8 h 30 à partir du 16 juin.

La directrice,
Mme Solange Petit
Clinique des Tilleuls
""", {"title":"Nouveaux horaires d'ouverture","authors":["Solange Petit"],"date":"2025-06-06","doc_type":"memo","organization":"Clinique des Tilleuls","language":"fr"}),
("d24", "html", """# Annual report: volunteer drivers

Compiled by Winston Achebe and Laura Finch
Rowanberry Trust

Date: 31 March 2025

Volunteers drove 14,200 miles, up from 11,900 the year before.
""", {"title":"Annual report: volunteer drivers","authors":["Winston Achebe","Laura Finch"],"date":"2025-03-31","doc_type":"report","organization":"Rowanberry Trust","language":"en"}),
("d25", "docx", """# Press release

**Pellworth Council approves a new cycle route**

Pellworth, 10 October 2025

Pellworth Council last night approved a cycle route along the canal.

Issued by: Councillor Trevor Mbatha, Cabinet Member for Transport
Pellworth Council
""", {"title":"Pellworth Council approves a new cycle route","authors":["Trevor Mbatha"],"date":"2025-10-10","doc_type":"press_release","organization":"Pellworth Council","language":"en"}),
("d26", "odt", """# Protokoll: Elternbeirat

Grundschule am Weiher
Datum: 13. November 2025

Anwesend: Sabrina Voigt (Vorsitz), Emre Aydin, Claudia Roth-Meyer

Protokollführung: Emre Aydin

Der Beirat plant einen Flohmarkt im März.
""", {"title":"Protokoll: Elternbeirat","authors":["Emre Aydin"],"date":"2025-11-13","doc_type":"minutes","organization":"Grundschule am Weiher","language":"de"}),
("d27", "pdf", """# User manual: Model K2 dehumidifier

Drystone Appliances
Revision date: 24 January 2025

Empty the tank when the red light comes on.

Do not cover the air outlet.
""", {"title":"User manual: Model K2 dehumidifier","authors":[],"date":"2025-01-24","doc_type":"manual","organization":"Drystone Appliances","language":"en"}),
("d28", "html", """# Memorandum

**Subject: Laptop returns**

Date: 27 June 2025

Leavers must hand in their laptop on their last working day.

Best wishes,
Dr. Harriet Quill, Head of IT
Mossgate Pharmaceuticals
""", {"title":"Laptop returns","authors":["Harriet Quill"],"date":"2025-06-27","doc_type":"memo","organization":"Mossgate Pharmaceuticals","language":"en"}),
("d29", "docx", """# Nota de prensa

**El Teatro Lumbre estrena una comedia sobre el mar**

Cádiz, 30 de octubre de 2025

El Teatro Lumbre estrena el 14 de noviembre la comedia "Marea baja".

Gabinete de prensa: Sr. Joaquín Belmonte, Teatro Lumbre
""", {"title":"El Teatro Lumbre estrena una comedia sobre el mar","authors":["Joaquín Belmonte"],"date":"2025-10-30","doc_type":"press_release","organization":"Teatro Lumbre","language":"es"}),
("d30", "odt", """**Pinnacle Roofing Ltd**
6 Foundry Way

2 December 2025

Dear Sir or Madam,

# Re: Quotation for the chapel roof

Our price for the slate repair is 4,850 pounds, valid for 60 days.

Yours faithfully,

Graham Tolliver
Estimator
""", {"title":"Re: Quotation for the chapel roof","authors":["Graham Tolliver"],"date":"2025-12-02","doc_type":"letter","organization":"Pinnacle Roofing Ltd","language":"en"}),
("d31", "pdf", """# Press release

**Elmcroft Brewery bottles its first alcohol-free stout**

Norwich, 17 February 2025

Elmcroft Brewery has bottled its first alcohol-free stout.

Contact: Philippa Dunne (Head of Marketing), Elmcroft Brewery
""", {"title":"Elmcroft Brewery bottles its first alcohol-free stout","authors":["Philippa Dunne"],"date":"2025-02-17","doc_type":"press_release","organization":"Elmcroft Brewery","language":"en"}),
("d32", "html", """# Relazione: stato del ponte pedonale

Comune di Valchiara
Data: 9 aprile 2025

A cura dell'Ing. Stefano Marchetti

Il ponte è sicuro, ma il corrimano va sostituito entro l'estate.
""", {"title":"Relazione: stato del ponte pedonale","authors":["Stefano Marchetti"],"date":"2025-04-09","doc_type":"report","organization":"Comune di Valchiara","language":"it"}),
("d33", "docx", """# Meeting notes: website redesign

Date: 12 August 2025

Attendees: Carla Winslow, Bashir Noor, Greta Ohlsson

Note-taker: Bashir Noor

Decision: launch the new site in October, after the photo shoot.
""", {"title":"Meeting notes: website redesign","authors":["Bashir Noor"],"date":"2025-08-12","doc_type":"minutes","organization":None,"language":"en"}),
("d34", "odt", """# Pressemitteilung

**Radwerk Isar stellt das leichteste Lastenrad vor**

München, 21. März 2025

Radwerk Isar stellt ein Lastenrad mit nur 19 Kilogramm vor.

Kontakt für die Presse:
Frau Jana Kowalski
Radwerk Isar AG
""", {"title":"Radwerk Isar stellt das leichteste Lastenrad vor","authors":["Jana Kowalski"],"date":"2025-03-21","doc_type":"press_release","organization":"Radwerk Isar AG","language":"de"}),
("d35", "pdf", """# Notice: water supply interruption

Glenmoor Water
Issued: 25 November 2025

Water will be off in Hill Street from 09:00 to 13:00 on 1 December.

Issued by the Customer Operations team
""", {"title":"Notice: water supply interruption","authors":[],"date":"2025-11-25","doc_type":"other","organization":"Glenmoor Water","language":"en"}),
("d36", "html", """# Memo: summer rota

From: Roisin Kell (Ward Manager)
To: Nursing staff, St Brannoc's Hospital
Date: 1 May 2025

Please send your leave requests by 16 May. Ask Tomas Whitby if the form does not open.
""", {"title":"Memo: summer rota","authors":["Roisin Kell"],"date":"2025-05-01","doc_type":"memo","organization":"St Brannoc's Hospital","language":"en"}),
("d37", "docx", """# Beleid: gebruik van sociale media

Stichting Zonnehof
Datum: 17 maart 2025

Medewerkers delen geen foto's van bewoners.

Vastgesteld door drs. Pieter van Loon, bestuurder
""", {"title":"Beleid: gebruik van sociale media","authors":["Pieter van Loon"],"date":"2025-03-17","doc_type":"policy","organization":"Stichting Zonnehof","language":"nl"}),
("d38", "odt", """# Research note: Counting swifts from rooftops

By Dr. Annika Solberg and Prof. Miles Okonjo

Institute of Urban Ecology
4 July 2025

## Summary

Rooftop counts found twice as many nests as street counts.
""", {"title":"Research note: Counting swifts from rooftops","authors":["Annika Solberg","Miles Okonjo"],"date":"2025-07-04","doc_type":"paper","organization":"Institute of Urban Ecology","language":"en"}),
("d39", "pdf", """**Atelier Boisclair**
11 rue des Lilas, Tours

Tours, le 19 novembre 2025

Madame Renaud,

# Objet : Devis pour la bibliothèque sur mesure

Vous trouverez ci-joint le devis pour la bibliothèque en chêne.

Je vous prie d'agréer, Madame, mes salutations distinguées.

Bastien Leroux
Ébéniste
""", {"title":"Objet : Devis pour la bibliothèque sur mesure","authors":["Bastien Leroux"],"date":"2025-11-19","doc_type":"letter","organization":"Atelier Boisclair","language":"fr"}),
("d40", "html", """# Press release

**Whinfell Outdoor recalls its trail stove**

Kendal, 6 March 2025

Whinfell Outdoor is recalling the T1 trail stove because the valve can stick.

"Safety comes first," said founder Marcus Whinfell.

Further information: Sian Prosser, Customer Care Manager, Whinfell Outdoor Ltd
""", {"title":"Whinfell Outdoor recalls its trail stove","authors":["Sian Prosser"],"date":"2025-03-06","doc_type":"press_release","organization":"Whinfell Outdoor Ltd","language":"en"}),
("d41", "docx", """# Incident report: forklift collision

Date of report: 23 September 2025

A forklift clipped a racking upright in bay 12. Nobody was hurt.

Reported by: Mr. Dominic Farrugia, Shift Supervisor
Site: Halberd Distribution Centre
""", {"title":"Incident report: forklift collision","authors":["Dominic Farrugia"],"date":"2025-09-23","doc_type":"report","organization":"Halberd Distribution Centre","language":"en"}),
("d42", "odt", """# Acta de la reunión: junta de vecinos

Comunidad Calle Olmo 7
Fecha: 5 de febrero de 2025

Asistentes: Rosa Iglesias (presidenta), Manuel Cid, Teresa Lago

Secretario: Manuel Cid

Se aprueba pintar la escalera en abril.
""", {"title":"Acta de la reunión: junta de vecinos","authors":["Manuel Cid"],"date":"2025-02-05","doc_type":"minutes","organization":"Comunidad Calle Olmo 7","language":"es"}),
("d43", "pdf", """# Memo

**To:** Branch managers
**From:** Sir Alastair Broome
**Cc:** Jennifer Hale
**Date:** 29 October 2025
**Subject:** Christmas opening hours

Branches close at 16:00 on 24 December.

Broome & Hale Booksellers
""", {"title":"Christmas opening hours","authors":["Alastair Broome"],"date":"2025-10-29","doc_type":"memo","organization":"Broome & Hale Booksellers","language":"en"}),
("d44", "html", """# Comunicato stampa

**Il Festival delle Lanterne torna sul lago**

Como, 2 luglio 2025

Il Festival delle Lanterne torna sul lago dal 18 al 20 luglio.

Per informazioni: Sig.ra Chiara Bonetti, Associazione Lago Vivo
""", {"title":"Il Festival delle Lanterne torna sul lago","authors":["Chiara Bonetti"],"date":"2025-07-02","doc_type":"press_release","organization":"Associazione Lago Vivo","language":"it"}),
("d45", "docx", """# Staff bulletin 9

Dunmarrow Shipyard
22 December 2025

The yard is closed from 24 December to 2 January.

Happy holidays from all of us,

Eilidh Munro, HR Director
""", {"title":"Staff bulletin 9","authors":["Eilidh Munro"],"date":"2025-12-22","doc_type":"other","organization":"Dunmarrow Shipyard","language":"en"}),
("d46", "odt", """# Press release

**Thornbury Museum returns a borrowed bell**

Thornbury, 13 June 2025

Thornbury Museum has returned a ship's bell it borrowed in 1931.

Notes to editors: photographs are available from the curator, Dr. Lionel Asante, at Thornbury Museum.
""", {"title":"Thornbury Museum returns a borrowed bell","authors":["Lionel Asante"],"date":"2025-06-13","doc_type":"press_release","organization":"Thornbury Museum","language":"en"}),
("d47", "pdf", """# Inspection report: playground equipment

Safeplay Inspections Ltd
Client: Overton Parish Council

Inspected on 8 May 2025

The swing chains are worn and need replacing this month.

Inspector: Kenji Alderton
Signed: K. Alderton
""", {"title":"Inspection report: playground equipment","authors":["Kenji Alderton"],"date":"2025-05-08","doc_type":"report","organization":"Safeplay Inspections Ltd","language":"en"}),
("d48", "html", """# Rechnung 2025-118

Malerbetrieb Seidel
Rechnungsdatum: 30. Juni 2025

| Leistung | Betrag |
|---|---|
| Treppenhaus streichen | 1.250,00 |

Bearbeitet von: Uwe Seidel
""", {"title":"Rechnung 2025-118","authors":["Uwe Seidel"],"date":"2025-06-30","doc_type":"invoice","organization":"Malerbetrieb Seidel","language":"de"}),
]
