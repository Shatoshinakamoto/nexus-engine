"""NTI-113 held-out set 3: 44 hand-written documents (fictional people and organisations), the gate set for the
authors follow-up.

Written 2026-12-14 before any NTI-113 prompt or rule change, and never used to choose wording (sets 1 and 2 are spent:
their misses drove the v2 prompt and the NTI-113 plan row). Layouts lean on what set 2 missed: press releases and
memos whose author is only a signature or "Media contact" line, honorifics (Dr., Prof., Arch., Ing., Dott., Herr,
Frau, Mr, Ms), companies next to a signer, a signer plus a mentioned person, and several signers. Same entry shape and
truth conventions as docs.py / heldout2.py, plus one rule NTI-113 makes explicit:
  authors       people who wrote or signed it, WITHOUT honorifics or titles (Dr., Prof., Arch., Mr ...), never a
                company, a department or a mailbox name, never recipients, attendees or people only mentioned
  (other fields as in heldout2.py)
"""

DOCS = [
("c01", "docx", """# Press release

**Harbourline Ferries expands the Friday evening timetable**

12 March 2025

Harbourline Ferries will add two evening crossings on Fridays from 4 April.

Media contact:
Tomasz Wrona, Head of Communications
Harbourline Ferries
""", {"title":"Harbourline Ferries expands the Friday evening timetable","authors":["Tomasz Wrona"],"date":"2025-03-12","doc_type":"press_release","organization":"Harbourline Ferries","language":"en"}),
("c02", "pdf", """# MEMORANDUM

**To:** All laboratory staff
**From:** Dr. Amara Okafor, Safety Officer
**Date:** 3 February 2025
**Subject:** Autoclave servicing

The autoclave in room 4 is out of service on 10 and 11 February.

Dr. Amara Okafor
Safety Officer, Rowan Institute
""", {"title":"Autoclave servicing","authors":["Amara Okafor"],"date":"2025-02-03","doc_type":"memo","organization":"Rowan Institute","language":"en"}),
("c03", "odt", """# Pressemitteilung

**Stadtwerke Lindau senken den Strompreis zum 1. Juli**

Lindau, 18. Juni 2025

Die Stadtwerke Lindau senken den Arbeitspreis um 2,1 Cent je Kilowattstunde.

Pressekontakt: Herr Matthias Eberle, Stadtwerke Lindau GmbH
""", {"title":"Stadtwerke Lindau senken den Strompreis zum 1. Juli","authors":["Matthias Eberle"],"date":"2025-06-18","doc_type":"press_release","organization":"Stadtwerke Lindau GmbH","language":"de"}),
("c04", "html", """# Meeting notes: kitchen refit

Date: 22 April 2025

Attendees: Joan Whitlock, Ibrahim Saleh, Petra Novak

Notes taken by Petra Novak, Operations Manager, Larkfield Bakery

Decision: order the new oven in May.
""", {"title":"Meeting notes: kitchen refit","authors":["Petra Novak"],"date":"2025-04-22","doc_type":"minutes","organization":"Larkfield Bakery","language":"en"}),
("c05", "docx", """**Studio Moretti Architetti**
Via Garibaldi 12, Bologna

Bologna, 5 maggio 2025

Gentile signora Ricci,

# Oggetto: Sopralluogo del 12 maggio

Il sopralluogo è fissato per lunedì 12 maggio alle 9.30.

Cordiali saluti,

Arch. Luca Bianchi
""", {"title":"Oggetto: Sopralluogo del 12 maggio","authors":["Luca Bianchi"],"date":"2025-05-05","doc_type":"letter","organization":"Studio Moretti Architetti","language":"it"}),
("c06", "pdf", """# Communiqué de presse

**Les Ateliers Dufresne ouvrent une boutique à Nantes**

Nantes, le 2 octobre 2025

Les Ateliers Dufresne ouvrent leur première boutique le 15 octobre.

Contact presse : Mme Lucie Perrin, Les Ateliers Dufresne
""", {"title":"Les Ateliers Dufresne ouvrent une boutique à Nantes","authors":["Lucie Perrin"],"date":"2025-10-02","doc_type":"press_release","organization":"Les Ateliers Dufresne","language":"fr"}),
("c07", "odt", """# Memo: visitor parking

From: Ms Gwen Tallis (Facilities)
To: All staff, Ashgrove Logistics
Date: 14 July 2025

Visitor spaces 1 to 6 are reserved for customers from Monday.

Gwen Tallis
""", {"title":"Memo: visitor parking","authors":["Gwen Tallis"],"date":"2025-07-14","doc_type":"memo","organization":"Ashgrove Logistics","language":"en"}),
("c08", "html", """# Newsletter

**Spring term at Kestrel Primary School**

Kestrel Primary School, 28 February 2025

Reading week starts on 10 March. Please send in book bags every day.

Written by Mrs Alison Teague, Deputy Head
""", {"title":"Spring term at Kestrel Primary School","authors":["Alison Teague"],"date":"2025-02-28","doc_type":"other","organization":"Kestrel Primary School","language":"en"}),
("c09", "docx", """# Informe de mantenimiento: ascensores

Fecha: 3 de junio de 2025

Elaborado por: Ing. Rafael Montoya, Jefe de Mantenimiento
Edificio Torres del Sur

Los dos ascensores pasaron la revisión anual sin incidencias.
""", {"title":"Informe de mantenimiento: ascensores","authors":["Rafael Montoya"],"date":"2025-06-03","doc_type":"report","organization":"Edificio Torres del Sur","language":"es"}),
("c10", "pdf", """# Press release

**Nordvik Software launches a free tier**

Oslo, 9 September 2025

Nordvik Software today launched a free tier for teams of up to five people.

"We want small teams to start without a budget," said chief executive Ingrid Solheim.

For more information contact Henrik Aas, Nordvik Software.
""", {"title":"Nordvik Software launches a free tier","authors":["Henrik Aas"],"date":"2025-09-09","doc_type":"press_release","organization":"Nordvik Software","language":"en"}),
("c11", "odt", """# Beleidsnota: thuiswerken

Gemeente Waterbeek
Datum: 1 oktober 2025

Medewerkers mogen twee dagen per week thuiswerken.

Opgesteld door mevrouw drs. Karin Verhoeven, afdeling Personeelszaken
""", {"title":"Beleidsnota: thuiswerken","authors":["Karin Verhoeven"],"date":"2025-10-01","doc_type":"policy","organization":"Gemeente Waterbeek","language":"nl"}),
("c12", "html", """# Meeting minutes: parish council

Date: 6 November 2025

Present: Clare Hutton (chair), Dennis Moore, Fiona Gray, Rev. Alan Price

Minutes recorded by Fiona Gray, Clerk

Item 1: the churchyard wall repair was approved.
""", {"title":"Meeting minutes: parish council","authors":["Fiona Gray"],"date":"2025-11-06","doc_type":"minutes","organization":None,"language":"en"}),
("c13", "docx", """**Quill & Ink Printers**
14 Canal Street

8 January 2025

Dear Prof. Haldane,

# Re: Proofs for the annual lecture programme

The proofs are ready for you to approve by Friday.

Yours sincerely,

Sunita Rao
Account Manager
""", {"title":"Re: Proofs for the annual lecture programme","authors":["Sunita Rao"],"date":"2025-01-08","doc_type":"letter","organization":"Quill & Ink Printers","language":"en"}),
("c14", "pdf", """# Pressemitteilung

**Bäckerei Hofmann gewinnt Landespreis für Brot**

Passau, 25. August 2025

Die Bäckerei Hofmann erhielt den Landespreis für ihr Dinkelbrot.

Ansprechpartnerin: Frau Dr. Sabine Hofmann, Geschäftsführerin
Bäckerei Hofmann
""", {"title":"Bäckerei Hofmann gewinnt Landespreis für Brot","authors":["Sabine Hofmann"],"date":"2025-08-25","doc_type":"press_release","organization":"Bäckerei Hofmann","language":"de"}),
("c15", "odt", """# Quarterly report: customer complaints

Prepared by Yusuf Demir and Kate Mullins
Brightwater Insurance

Date: 15 April 2025

Complaints fell from 212 to 168 between the first two quarters.
""", {"title":"Quarterly report: customer complaints","authors":["Yusuf Demir","Kate Mullins"],"date":"2025-04-15","doc_type":"report","organization":"Brightwater Insurance","language":"en"}),
("c16", "html", """# Memo

**Subject: Fire drill on Thursday**

Date: 19 May 2025

All staff at Calloway Textiles should leave by the east stairs.

Regards,
Mr Ben Ashworth
Site Manager
""", {"title":"Fire drill on Thursday","authors":["Ben Ashworth"],"date":"2025-05-19","doc_type":"memo","organization":"Calloway Textiles","language":"en"}),
("c17", "docx", """# Nota de imprensa

**Cafés Serra apresenta nova mistura de verão**

Porto, 11 de junho de 2025

A Cafés Serra apresenta a mistura "Maré" a partir de 20 de junho.

Contacto de imprensa: Dr. Tiago Serra, Cafés Serra
""", {"title":"Cafés Serra apresenta nova mistura de verão","authors":["Tiago Serra"],"date":"2025-06-11","doc_type":"press_release","organization":"Cafés Serra","language":"pt"}),
("c18", "pdf", """# Invoice 2025-0412

Ridgeway Plumbing Ltd
9 Station Yard

Invoice date: 12 April 2025

| Item | Amount |
|---|---|
| Boiler service | 85.00 |

Invoiced by: Colin Marsh
""", {"title":"Invoice 2025-0412","authors":["Colin Marsh"],"date":"2025-04-12","doc_type":"invoice","organization":"Ridgeway Plumbing Ltd","language":"en"}),
("c19", "odt", """# Policy: use of personal devices

Marlowe Council
Effective: 1 March 2025

Personal phones may be used for work email only with a screen lock.

Approved by Councillor Eleanor Voss, Chair of the Digital Committee
""", {"title":"Policy: use of personal devices","authors":["Eleanor Voss"],"date":"2025-03-01","doc_type":"policy","organization":"Marlowe Council","language":"en"}),
("c20", "html", """# Press release

**Greenfold Packaging wins the circular economy award**

Leeds, 7 November 2025

Greenfold Packaging has won this year's circular economy award.

Contact: Prof. Neil Eastwood and Aisha Karim, Greenfold Packaging
""", {"title":"Greenfold Packaging wins the circular economy award","authors":["Neil Eastwood","Aisha Karim"],"date":"2025-11-07","doc_type":"press_release","organization":"Greenfold Packaging","language":"en"}),
("c21", "docx", """# Memorandum

**To:** Department heads
**From:** Dott.ssa Giulia Ferrante
**Date:** 20 January 2025
**Oggetto:** Chiusura estiva

L'ufficio resterà chiuso dal 4 al 18 agosto.

Giulia Ferrante
Direzione Amministrativa, Comune di Ravenna
""", {"title":"Chiusura estiva","authors":["Giulia Ferrante"],"date":"2025-01-20","doc_type":"memo","organization":"Comune di Ravenna","language":"it"}),
("c22", "pdf", """# Conference paper: Low-cost soil moisture sensing

Leila Haddad, Peter Lindqvist
Department of Biosystems, Northgate University

Published: 2 September 2025

## Abstract

We compare three capacitive probes against oven-dried samples.
""", {"title":"Conference paper: Low-cost soil moisture sensing","authors":["Leila Haddad","Peter Lindqvist"],"date":"2025-09-02","doc_type":"paper","organization":"Northgate University","language":"en"}),
("c23", "odt", """# Comunicado de prensa

**Bodegas Alcántara recibe medalla de oro en Madrid**

Madrid, 16 de septiembre de 2025

Bodegas Alcántara ganó la medalla de oro con su tinto de 2022.

Contacto: Sra. Marta Quintero, Bodegas Alcántara
""", {"title":"Bodegas Alcántara recibe medalla de oro en Madrid","authors":["Marta Quintero"],"date":"2025-09-16","doc_type":"press_release","organization":"Bodegas Alcántara","language":"es"}),
("c24", "html", """# Weekly update: allotment society

Date: 30 June 2025

The water butts were refilled. The shed key is with Harold.

Thanks,
Agnes Blythe (Secretary)
Willowbank Allotment Society
""", {"title":"Weekly update: allotment society","authors":["Agnes Blythe"],"date":"2025-06-30","doc_type":"other","organization":"Willowbank Allotment Society","language":"en"}),
("c25", "docx", """# Press release

**Tidewater Bank opens an advice centre in Cardiff**

Cardiff, 3 December 2025

Tidewater Bank opens a free money advice centre on 15 December.

Enquiries to: Rhys Pritchard, Corporate Affairs, Tidewater Bank plc
""", {"title":"Tidewater Bank opens an advice centre in Cardiff","authors":["Rhys Pritchard"],"date":"2025-12-03","doc_type":"press_release","organization":"Tidewater Bank plc","language":"en"}),
("c26", "pdf", """# Handbuch: Wartung der Heizungsanlage

Hausverwaltung Berger & Söhne
Stand: 10. Februar 2025

Der Filter ist alle sechs Monate zu wechseln.

Verfasser: Dipl.-Ing. Olaf Berger
""", {"title":"Handbuch: Wartung der Heizungsanlage","authors":["Olaf Berger"],"date":"2025-02-10","doc_type":"manual","organization":"Hausverwaltung Berger & Söhne","language":"de"}),
("c27", "odt", """# Minutes: tenants' association

Date: 12 March 2025

Present: Nadia Boyce (chair), Lars Holm, Tess Arkwright

Apologies: Gareth Lowe

Minutes by Lars Holm, Treasurer

The meeting agreed a new rota for the stairwell cleaning.
""", {"title":"Minutes: tenants' association","authors":["Lars Holm"],"date":"2025-03-12","doc_type":"minutes","organization":None,"language":"en"}),
("c28", "html", """# Lettre d'information

**Association Les Petits Pas: programme de mars**

Lyon, 24 février 2025

Les ateliers reprennent le 3 mars.

Rédigé par Mme Odile Marchand, présidente
""", {"title":"Association Les Petits Pas: programme de mars","authors":["Odile Marchand"],"date":"2025-02-24","doc_type":"other","organization":"Association Les Petits Pas","language":"fr"}),
("c29", "docx", """# Memo: new expenses form

From: Samuel Okonkwo, Finance
Skybridge Consulting

Date: 7 April 2025

Please use the new form from 1 May. Questions go to Priya Menon.
""", {"title":"Memo: new expenses form","authors":["Samuel Okonkwo"],"date":"2025-04-07","doc_type":"memo","organization":"Skybridge Consulting","language":"en"}),
("c30", "pdf", """# Press release

**University of Eastmoor opens a new library**

Eastmoor, 17 January 2025

The University of Eastmoor opens its new library on 3 February.

Media enquiries:
Dr. Helen Marsh
Press Office, University of Eastmoor
""", {"title":"University of Eastmoor opens a new library","authors":["Helen Marsh"],"date":"2025-01-17","doc_type":"press_release","organization":"University of Eastmoor","language":"en"}),
("c31", "odt", """# Brief: Mietminderung

Hannelore Kraus
Bachgasse 4, 50667 Köln

Köln, 11. Mai 2025

Sehr geehrter Herr Winter,

hiermit zeige ich einen Mangel an: Die Heizung im Bad ist ausgefallen.

Mit freundlichen Grüßen

Hannelore Kraus
""", {"title":"Brief: Mietminderung","authors":["Hannelore Kraus"],"date":"2025-05-11","doc_type":"letter","organization":None,"language":"de"}),
("c32", "html", """# Safety bulletin 14

Millbrook Chemicals Ltd
Issued: 8 October 2025

Gloves must be worn when decanting solvent drums.

Issued by Prof. Dame Rosalind Keane, Director of Safety, and Tom Yates, Site Supervisor
""", {"title":"Safety bulletin 14","authors":["Rosalind Keane","Tom Yates"],"date":"2025-10-08","doc_type":"other","organization":"Millbrook Chemicals Ltd","language":"en"}),
("c33", "docx", """# Perspresentatie

**Fietsenmaker Janssen verhuist naar het centrum**

Utrecht, 20 mei 2025

Fietsenmaker Janssen opent op 1 juni de nieuwe winkel aan de Oudegracht.

Voor meer informatie: de heer Bram Janssen, Fietsenmaker Janssen
""", {"title":"Fietsenmaker Janssen verhuist naar het centrum","authors":["Bram Janssen"],"date":"2025-05-20","doc_type":"press_release","organization":"Fietsenmaker Janssen","language":"nl"}),
("c34", "pdf", """# Report: Noise survey, Dock Road

Prepared for Harlow Borough Council
Date: 26 September 2025

Author: Dr. Maya Chandran, Acoustic Consultant, Echo Lane Acoustics

Night-time levels exceeded the limit on 9 of 14 nights.
""", {"title":"Report: Noise survey, Dock Road","authors":["Maya Chandran"],"date":"2025-09-26","doc_type":"report","organization":"Echo Lane Acoustics","language":"en"}),
("c35", "odt", """# Memo: server maintenance window

Date: 4 June 2025

The mail server is offline from 22:00 to 23:00 on Saturday.

Thanks,

Ola Nilsen
IT Operations, Fjordline Shipping
""", {"title":"Memo: server maintenance window","authors":["Ola Nilsen"],"date":"2025-06-04","doc_type":"memo","organization":"Fjordline Shipping","language":"en"}),
("c36", "html", """# Press release

**Ashdown Community Hospital recruits twenty nurses**

Ashdown, 13 August 2025

Ashdown Community Hospital will recruit twenty nurses this autumn.

Contact: Sister Joy Mbeki, Recruitment Lead, Ashdown Community Hospital
""", {"title":"Ashdown Community Hospital recruits twenty nurses","authors":["Joy Mbeki"],"date":"2025-08-13","doc_type":"press_release","organization":"Ashdown Community Hospital","language":"en"}),
("c37", "docx", """# Carta: confirmación de reserva

Hotel Mirador del Sur
Málaga, 2 de marzo de 2025

Estimado Sr. Vidal:

Le confirmamos su reserva del 14 al 17 de abril.

Atentamente,

Pilar Navarro
Recepción
""", {"title":"Carta: confirmación de reserva","authors":["Pilar Navarro"],"date":"2025-03-02","doc_type":"letter","organization":"Hotel Mirador del Sur","language":"es"}),
("c38", "pdf", """# Minutes of the finance committee

Pennine Housing Association
Date: 21 May 2025

Present: Judith Cole, Walter Dunne, Zainab Ali

Minutes taken by Zainab Ali, Committee Secretary

The budget for roof repairs was approved.
""", {"title":"Minutes of the finance committee","authors":["Zainab Ali"],"date":"2025-05-21","doc_type":"minutes","organization":"Pennine Housing Association","language":"en"}),
("c39", "odt", """# Press release

**Solent Wind Partners submits plans for a new array**

Southampton, 29 October 2025

Solent Wind Partners has submitted plans for a 40-turbine array.

Signed: Prof. Ewan Mackenzie, Chief Executive
Solent Wind Partners
""", {"title":"Solent Wind Partners submits plans for a new array","authors":["Ewan Mackenzie"],"date":"2025-10-29","doc_type":"press_release","organization":"Solent Wind Partners","language":"en"}),
("c40", "html", """# Anleitung: Rauchmelder prüfen

Hausverwaltung Neumann
Stand: 5. Januar 2025

Prüfen Sie den Rauchmelder einmal im Monat mit der Testtaste.

Ihr Ansprechpartner: Herr Dr. Jonas Neumann
""", {"title":"Anleitung: Rauchmelder prüfen","authors":["Jonas Neumann"],"date":"2025-01-05","doc_type":"manual","organization":"Hausverwaltung Neumann","language":"de"}),
("c41", "docx", """# Memo: holiday cover

From: Imogen Fraser
To: The planning team
Cc: Mr Callum Reid, Ms Dana Wolfe

Date: 16 June 2025

Imogen Fraser
Aldgate Planning Partners
""", {"title":"Memo: holiday cover","authors":["Imogen Fraser"],"date":"2025-06-16","doc_type":"memo","organization":"Aldgate Planning Partners","language":"en"}),
("c42", "pdf", """# Press release

**Merrow Dairy to double its milk collection**

Guildford, 4 March 2025

Merrow Dairy will double its collection from local farms by next year.

Further information from Mr Dev Patel, Merrow Dairy
""", {"title":"Merrow Dairy to double its milk collection","authors":["Dev Patel"],"date":"2025-03-04","doc_type":"press_release","organization":"Merrow Dairy","language":"en"}),
("c43", "odt", """# Research note: pollinator counts

Abel Tesfaye, PhD
Institute for Field Ecology

Date: 18 July 2025

Counts rose by a third in the margins planted in 2023.
""", {"title":"Research note: pollinator counts","authors":["Abel Tesfaye"],"date":"2025-07-18","doc_type":"report","organization":"Institute for Field Ecology","language":"en"}),
("c44", "html", """# Comunicato stampa

**Caseificio Valsesia presenta il nuovo formaggio stagionato**

Varallo, 9 aprile 2025

Il Caseificio Valsesia presenta un formaggio stagionato dodici mesi.

Referente stampa: dott. Marco Bellini, Caseificio Valsesia
""", {"title":"Caseificio Valsesia presenta il nuovo formaggio stagionato","authors":["Marco Bellini"],"date":"2025-04-09","doc_type":"press_release","organization":"Caseificio Valsesia","language":"it"}),
]
