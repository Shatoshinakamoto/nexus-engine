"""NTI-151 held-out set 6: 48 hand-written documents (fictional people and organisations), the gate set for the
front-matter authors follow-up after the narrowly met NTI-149 gate (titles left in front of a name).

Purpose
    Written 2026-12-22 and committed BEFORE any NTI-151 code or prompt change and before any run on it. Sets 1 to 5
    are spent (their misses drove earlier changes) and serve as development data only. The gate runs on this set once
    for the chosen candidate; its misses are never used to choose wording or rules for a re-run on the same set.

Layouts
    The same families as sets 3 to 5 (press releases, memos, letters, reports, minutes, policies, newsletters,
    invoices, papers, manuals; en, de, fr, es, it, nl, pt; 12 documents in each of docx, odt, pdf, html), with people
    in every role. About two in five authors carry a title, rank or degree in front of or behind the name; several
    people have two given names or a given name that is also a title word (Dean, Earl, Prince), which must stay.

Truth conventions (unchanged from heldout5.py)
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
("f01", "docx", """# Press release

**Quayside Ferries orders two electric boats**

Poole, 14 January 2025

Quayside Ferries has ordered two electric passenger boats for the harbour crossing.

"The crossing will be silent by 2027," said managing director Orla Fenwick.

Media contact: Commander Rhys Talbot, Quayside Ferries.
""", {"title":"Quayside Ferries orders two electric boats","authors":["Rhys Talbot"],"date":"2025-01-14","doc_type":"press_release","organization":"Quayside Ferries","language":"en"}),
("f02", "odt", """# Memo

**To:** Ward sisters
**From:** Matron Edith Calloway
**Date:** 3 February 2025
**Subject:** Visiting hours during the flu season

Visiting is limited to one person per patient between 14:00 and 16:00.

St Brannock Hospital
""", {"title":"Visiting hours during the flu season","authors":["Edith Calloway"],"date":"2025-02-03","doc_type":"memo","organization":"St Brannock Hospital","language":"en"}),
("f03", "pdf", """Kanzlei Brunnhuber & Partner

Regensburg, 11. Februar 2025

Sehr geehrter Herr Aydin,

**Betreff: Fristverlängerung im Verfahren 4 O 112/24**

das Gericht hat die Frist bis zum 15. März verlängert.

Mit freundlichen Grüßen

RA Tobias Brunnhuber
""", {"title":"Fristverlängerung im Verfahren 4 O 112/24","authors":["Tobias Brunnhuber"],"date":"2025-02-11","doc_type":"letter","organization":"Kanzlei Brunnhuber & Partner","language":"de"}),
("f04", "html", """# Compte rendu de la réunion du conseil syndical

Résidence Les Tilleuls, le 20 février 2025

Présents : Mme Odile Garnier (présidente), M. Loïc Brière, Mme Inès Morvan

1. Ravalement de la façade : devis retenu.
2. Local à vélos : travaux en avril.

Compte rendu rédigé par Inès Morvan.
""", {"title":"Compte rendu de la réunion du conseil syndical","authors":["Inès Morvan"],"date":"2025-02-20","doc_type":"minutes","organization":"Résidence Les Tilleuls","language":"fr"}),
("f05", "docx", """# Informe de inspección de la cubierta

Cliente: Comunidad de Propietarios Avenida del Puerto 12

Fecha: 4 de marzo de 2025

La cubierta presenta filtraciones en el lado norte. Se recomienda sustituir la tela asfáltica.

Arq. Marcelo Quiroga

Estudio Quiroga Arquitectos
""", {"title":"Informe de inspección de la cubierta","authors":["Marcelo Quiroga"],"date":"2025-03-04","doc_type":"report","organization":"Estudio Quiroga Arquitectos","language":"es"}),
("f06", "odt", """# Verbale dell'assemblea dei soci

Cooperativa Agricola Valsolda, 12 marzo 2025

Presenti: Piero Lanzani (presidente), Marta Colombini, Dario Fumagalli, Elisa Rota

1. Approvazione del bilancio 2024.
2. Acquisto di una nuova pressa.

Il segretario verbalizzante: Rag. Elisa Rota
""", {"title":"Verbale dell'assemblea dei soci","authors":["Elisa Rota"],"date":"2025-03-12","doc_type":"minutes","organization":"Cooperativa Agricola Valsolda","language":"it"}),
("f07", "pdf", """# Nieuwsbrief maart 2025

Volkstuinvereniging De Akkerwinde

Het water gaat op 29 maart weer open. De compostbakken zijn vernieuwd.

De voorjaarsmarkt is op 12 april.

Vragen? Mail het bestuur.
""", {"title":"Nieuwsbrief maart 2025","authors":[],"date":None,"doc_type":"other","organization":"Volkstuinvereniging De Akkerwinde","language":"nl"}),
("f08", "html", """# Comunicado de imprensa

**Museu do Azulejo de Tavira abre nova ala**

Tavira, 18 de março de 2025

O Museu do Azulejo de Tavira inaugura em maio uma ala dedicada ao século XVIII.

«É o maior investimento da nossa história», afirmou a diretora Leonor Sarmento.

Contacto para a imprensa: Eng.º Duarte Felgueiras
""", {"title":"Museu do Azulejo de Tavira abre nova ala","authors":["Duarte Felgueiras"],"date":"2025-03-18","doc_type":"press_release","organization":"Museu do Azulejo de Tavira","language":"pt"}),
("f09", "docx", """# Invoice 2291

Pennyfarthing Cycle Repairs, Mill Lane

Invoice date: 21 March 2025

| Item | Amount |
| --- | --- |
| Full service | 85.00 |
| Brake pads | 18.00 |

Total due: 103.00. Payment within 14 days.
""", {"title":"Invoice 2291","authors":[],"date":"2025-03-21","doc_type":"invoice","organization":"Pennyfarthing Cycle Repairs","language":"en"}),
("f10", "odt", """# Annual safeguarding report 2024

Thornbury Rowing Club

Prepared by Mary Anne Tolliver, Welfare Officer

2 April 2025

All coaches renewed their checks in 2024. Two concerns were raised and closed.
""", {"title":"Annual safeguarding report 2024","authors":["Mary Anne Tolliver"],"date":"2025-04-02","doc_type":"report","organization":"Thornbury Rowing Club","language":"en"}),
("f11", "pdf", """# Minutes of the parish council meeting

Little Wenlock Parish Council, 8 April 2025

Present: Cllr Agnes Whitcombe (chair), Cllr Bernard Oyelaran, Cllr Susan Petrakis

Apologies: Cllr Dean Hollis

1. The bus shelter will be repaired in May.
2. The grass cutting contract was renewed.

Minutes taken by the clerk, Dean Okafor.
""", {"title":"Minutes of the parish council meeting","authors":["Dean Okafor"],"date":"2025-04-08","doc_type":"minutes","organization":"Little Wenlock Parish Council","language":"en"}),
("f12", "html", """# Dienstanweisung: Umgang mit Fundsachen

Stadtwerke Lindenau, gültig ab 15. April 2025

Fundsachen werden am selben Tag im Fundbuch eingetragen und nach sechs Monaten versteigert.

Freigegeben von Dipl.-Ing. Henrike Vossberg, Betriebsleitung
""", {"title":"Dienstanweisung: Umgang mit Fundsachen","authors":["Henrike Vossberg"],"date":"2025-04-15","doc_type":"policy","organization":"Stadtwerke Lindenau","language":"de"}),
("f13", "docx", """# Note de service

**De :** Le Colonel Armand Tessier
**À :** Chefs de section
**Date :** 22 avril 2025
**Objet :** Exercice d'évacuation du 6 mai

L'exercice commencera à 9 h. Aucun véhicule ne quittera la caserne avant la fin.

Centre de secours de Vauclair
""", {"title":"Exercice d'évacuation du 6 mai","authors":["Armand Tessier"],"date":"2025-04-22","doc_type":"memo","organization":"Centre de secours de Vauclair","language":"fr"}),
("f14", "odt", """# Carta a los socios

Club Náutico Punta Brava, 29 de abril de 2025

Estimados socios:

La regata de primavera se celebrará el 17 de mayo. Las inscripciones cierran el día 10.

Un saludo,

Juan Carlos Benítez
Presidente
""", {"title":"Carta a los socios","authors":["Juan Carlos Benítez"],"date":"2025-04-29","doc_type":"letter","organization":"Club Náutico Punta Brava","language":"es"}),
("f15", "pdf", """# Relazione tecnica sull'impianto di riscaldamento

Condominio Via dei Glicini 8

Data: 6 maggio 2025

La caldaia ha un rendimento dell'84 per cento. Si consiglia la sostituzione entro due anni.

P.I. Gianluca Sartori

Termotecnica Sartori
""", {"title":"Relazione tecnica sull'impianto di riscaldamento","authors":["Gianluca Sartori"],"date":"2025-05-06","doc_type":"report","organization":"Termotecnica Sartori","language":"it"}),
("f16", "html", """# Persbericht

**Zwembad De Vliet krijgt zonnepanelen**

Leiden, 13 mei 2025

Zwembad De Vliet plaatst deze zomer 400 zonnepanelen op het dak.

"Daarmee verwarmen we het hele buitenbad", zegt wethouder Karin Oosterhuis.

Noot voor de redactie: voor meer informatie kunt u contact opnemen met drs. Sander Wiegersma.
""", {"title":"Zwembad De Vliet krijgt zonnepanelen","authors":["Sander Wiegersma"],"date":"2025-05-13","doc_type":"press_release","organization":"Zwembad De Vliet","language":"nl"}),
("f17", "docx", """# Circular interna

**De:** Prof.ª Doutora Helena Bragança
**Para:** Docentes do departamento
**Data:** 20 de maio de 2025
**Assunto:** Calendário de exames

Os exames decorrem de 16 a 27 de junho. As pautas são entregues até 4 de julho.

Instituto Politécnico do Sado
""", {"title":"Calendário de exames","authors":["Helena Bragança"],"date":"2025-05-20","doc_type":"memo","organization":"Instituto Politécnico do Sado","language":"pt"}),
("f18", "odt", """# User guide: Kestrel K2 label printer

Kestrel Devices, edition of 27 May 2025

1. Load the roll with the labels facing up.
2. Hold the feed button for three seconds to calibrate.

Support: support desk, weekdays 8 to 17.
""", {"title":"User guide: Kestrel K2 label printer","authors":[],"date":"2025-05-27","doc_type":"manual","organization":"Kestrel Devices","language":"en"}),
("f19", "pdf", """# Letter to parents

Oakhanger Primary School

3 June 2025

Dear parents and carers,

Sports day is on Friday 20 June. Children should bring a hat and a water bottle.

Yours sincerely,

Headteacher Priscilla Envoldsen
""", {"title":"Letter to parents","authors":["Priscilla Envoldsen"],"date":"2025-06-03","doc_type":"letter","organization":"Oakhanger Primary School","language":"en"}),
("f20", "html", """# Soil sampling on former allotments: a short field study

Jean Pierre Vasseur and Amara Oduya

Fenwick Institute of Land Science

10 June 2025

## Abstract

We sampled 40 plots and found lead above the guideline value in six.
""", {"title":"Soil sampling on former allotments: a short field study","authors":["Jean Pierre Vasseur", "Amara Oduya"],"date":"2025-06-10","doc_type":"paper","organization":"Fenwick Institute of Land Science","language":"en"}),
("f21", "docx", """# Pressemitteilung

**Feuerwehr Altenbruch erhält neues Löschfahrzeug**

Altenbruch, 17. Juni 2025

Die Freiwillige Feuerwehr Altenbruch hat ein neues Löschfahrzeug in Dienst gestellt.

„Das alte Fahrzeug war 31 Jahre alt“, sagte Bürgermeisterin Silke Mahnke.

Pressekontakt: Brandmeister Jörn Hinrichsen
""", {"title":"Feuerwehr Altenbruch erhält neues Löschfahrzeug","authors":["Jörn Hinrichsen"],"date":"2025-06-17","doc_type":"press_release","organization":"Freiwillige Feuerwehr Altenbruch","language":"de"}),
("f22", "odt", """# Facture n° 5510

Menuiserie Lagarde, 3 rue des Charrons

Date de facturation : 24 juin 2025

| Désignation | Montant |
| --- | --- |
| Porte en chêne | 940,00 |
| Pose | 210,00 |

Total TTC : 1 380,00 €
""", {"title":"Facture n° 5510","authors":[],"date":"2025-06-24","doc_type":"invoice","organization":"Menuiserie Lagarde","language":"fr"}),
("f23", "pdf", """# Política de teletrabajo

Gestoría Almenara, en vigor desde el 1 de julio de 2025

El teletrabajo es posible hasta dos días por semana, previo acuerdo con el responsable.

Aprobado por la Lcda. Rocío Almenara
""", {"title":"Política de teletrabajo","authors":["Rocío Almenara"],"date":"2025-07-01","doc_type":"policy","organization":"Gestoría Almenara","language":"es"}),
("f24", "html", """# Lettera ai genitori

Scuola dell'Infanzia Il Girasole

Bergamo, 8 luglio 2025

Gentili genitori,

la scuola riaprirà lunedì 8 settembre. L'inserimento dei nuovi iscritti sarà graduale.

Cordiali saluti

Suor Benedetta Carminati
""", {"title":"Lettera ai genitori","authors":["Benedetta Carminati"],"date":"2025-07-08","doc_type":"letter","organization":"Scuola dell'Infanzia Il Girasole","language":"it"}),
("f25", "docx", """# Notulen van de ledenvergadering

Roeivereniging De Hunze, 15 juli 2025

Aanwezig: Joost Brandsma (voorzitter), Femke de Wilde, Ruben Postma, Lotte Haverkamp

1. De contributie blijft gelijk.
2. De nieuwe skiff wordt in september geleverd.

Notulist: Lotte Haverkamp
""", {"title":"Notulen van de ledenvergadering","authors":["Lotte Haverkamp"],"date":"2025-07-15","doc_type":"minutes","organization":"Roeivereniging De Hunze","language":"nl"}),
("f26", "odt", """# Relatório de vistoria ao elevador

Condomínio Edifício Miradouro

Data: 22 de julho de 2025

O elevador encontra-se em bom estado. Recomenda-se a substituição dos cabos em 2027.

Elaborado por Tiago Vilarinho, técnico de manutenção

Elevadores Atlântida
""", {"title":"Relatório de vistoria ao elevador","authors":["Tiago Vilarinho"],"date":"2025-07-22","doc_type":"report","organization":"Elevadores Atlântida","language":"pt"}),
("f27", "pdf", """# Memo

**To:** All volunteers
**From:** Brother Anselm Corrigan
**Cc:** Sister Philippa Rowe
**Date:** 29 July 2025
**Subject:** Soup kitchen rota for August

The Tuesday shift needs two more people. Please sign up on the board.

St Aldhelm's Mission
""", {"title":"Soup kitchen rota for August","authors":["Anselm Corrigan"],"date":"2025-07-29","doc_type":"memo","organization":"St Aldhelm's Mission","language":"en"}),
("f28", "html", """# Bulletin: road closures in August

Farleigh District Council

5 August 2025

Bridge Street closes from 11 to 22 August for resurfacing. Buses divert via Mill Road.

Residents with questions can ask the highways team.
""", {"title":"Bulletin: road closures in August","authors":[],"date":"2025-08-05","doc_type":"other","organization":"Farleigh District Council","language":"en"}),
("f29", "docx", """# Press release

**Tidewell Brewery wins regional award**

Whitby, 12 August 2025

Tidewell Brewery has won the best bitter award at the Northern Beer Festival.

"We have brewed it the same way since 1994," said head brewer Earl Santoro.

Enquiries: Chief Petty Officer (retd) Nadia Brackenridge, communications, Tidewell Brewery.
""", {"title":"Tidewell Brewery wins regional award","authors":["Nadia Brackenridge"],"date":"2025-08-12","doc_type":"press_release","organization":"Tidewell Brewery","language":"en"}),
("f30", "odt", """# Protokoll der Elternbeiratssitzung

Grundschule Am Mühlbach, 19. August 2025

Anwesend: Rektorin Almut Stiegler, Jens Kowalke, Derya Yildiz, Miriam Achenbach

1. Das Schulfest findet am 26. September statt.
2. Der Pausenhof erhält neue Bänke.

Protokoll: Miriam Achenbach
""", {"title":"Protokoll der Elternbeiratssitzung","authors":["Miriam Achenbach"],"date":"2025-08-19","doc_type":"minutes","organization":"Grundschule Am Mühlbach","language":"de"}),
("f31", "pdf", """# Rapport d'expertise : infiltration en sous-sol

Client : Copropriété du 14 rue des Lavandières

Date : 26 août 2025

L'eau provient d'une canalisation fissurée sous la cour. La réparation est estimée à 6 200 €.

Me Solène Kervadec, expert près la cour d'appel

Cabinet Kervadec Expertises
""", {"title":"Rapport d'expertise : infiltration en sous-sol","authors":["Solène Kervadec"],"date":"2025-08-26","doc_type":"report","organization":"Cabinet Kervadec Expertises","language":"fr"}),
("f32", "html", """# Nota de prensa

**La Banda Municipal de Requena estrena temporada**

Requena, 2 de septiembre de 2025

La Banda Municipal de Requena abrirá la temporada el 20 de septiembre con un concierto gratuito.

«Tocaremos obras de compositores locales», explicó el director Maestro Evaristo Pons.

Más información: Pilar Hinojosa, comunicación.
""", {"title":"La Banda Municipal de Requena estrena temporada","authors":["Pilar Hinojosa"],"date":"2025-09-02","doc_type":"press_release","organization":"Banda Municipal de Requena","language":"es"}),
("f33", "docx", """# Promemoria

**Da:** Cav. Ottavio Belluzzi
**A:** Tutti i capireparto
**Data:** 9 settembre 2025
**Oggetto:** Chiusura dello stabilimento il 1° novembre

Lo stabilimento resterà chiuso sabato 1° novembre. I turni saranno recuperati il 15.

Fonderie Belluzzi
""", {"title":"Chiusura dello stabilimento il 1° novembre","authors":["Ottavio Belluzzi"],"date":"2025-09-09","doc_type":"memo","organization":"Fonderie Belluzzi","language":"it"}),
("f34", "odt", """# Factuur 8804

Hoveniersbedrijf Ter Horst, Dorpsstraat 41

Factuurdatum: 16 september 2025

| Omschrijving | Bedrag |
| --- | --- |
| Snoeien haag | 180,00 |
| Afvoer groenafval | 45,00 |

Totaal: 225,00 euro
""", {"title":"Factuur 8804","authors":[],"date":"2025-09-16","doc_type":"invoice","organization":"Hoveniersbedrijf Ter Horst","language":"nl"}),
("f35", "pdf", """# Ata da reunião de direção

Associação de Moradores da Ribeira, 23 de setembro de 2025

Presentes: Padre Joaquim Serrano, Beatriz Nogueira, Rui Casimiro

1. Festa de São Martinho marcada para 11 de novembro.
2. Aprovada a compra de cadeiras.

Ata lavrada por Rui Casimiro.
""", {"title":"Ata da reunião de direção","authors":["Rui Casimiro"],"date":"2025-09-23","doc_type":"minutes","organization":"Associação de Moradores da Ribeira","language":"pt"}),
("f36", "html", """# Lockout procedure for the baling press

Ashdown Recycling, issued 30 September 2025

1. Switch off at the isolator and fit your own padlock.
2. Test the start button before reaching in.

Approved by Superintendent Gareth Mulholland
""", {"title":"Lockout procedure for the baling press","authors":["Gareth Mulholland"],"date":"2025-09-30","doc_type":"policy","organization":"Ashdown Recycling","language":"en"}),
("f37", "docx", """Castlereagh Veterinary Practice

7 October 2025

Dear Mrs Abernethy,

**Re: Vaccination reminder for Biscuit**

Biscuit's annual booster is due this month. Please ring us to book.

Kind regards,

Mary O'Driscoll MRCVS
""", {"title":"Vaccination reminder for Biscuit","authors":["Mary O'Driscoll"],"date":"2025-10-07","doc_type":"letter","organization":"Castlereagh Veterinary Practice","language":"en"}),
("f38", "odt", """# Newsletter, autumn 2025

Hadleigh Bell Ringers

Judge Rosalind Pemberton opened our restored ringing chamber on 4 October.

Practice nights move to Thursdays from November.

Edited by Winston Abayomi
""", {"title":"Newsletter, autumn 2025","authors":["Winston Abayomi"],"date":None,"doc_type":"other","organization":"Hadleigh Bell Ringers","language":"en"}),
("f39", "pdf", """# Hausmitteilung

**Von:** OStR Wolfram Lechner
**An:** Kollegium
**Datum:** 14. Oktober 2025
**Betreff:** Vertretungsplan in der Projektwoche

In der Projektwoche gilt ein eigener Vertretungsplan. Er hängt ab Montag im Lehrerzimmer.

Gymnasium Hohenried
""", {"title":"Vertretungsplan in der Projektwoche","authors":["Wolfram Lechner"],"date":"2025-10-14","doc_type":"memo","organization":"Gymnasium Hohenried","language":"de"}),
("f40", "html", """# Lettre aux adhérents

Chorale Les Voix du Lavoir

Angers, le 21 octobre 2025

Chers adhérents,

Le concert de Noël aura lieu le 13 décembre à l'église Saint-Serge.

Bien cordialement,

La cheffe de chœur, Maud Tréhorel
""", {"title":"Lettre aux adhérents","authors":["Maud Tréhorel"],"date":"2025-10-21","doc_type":"letter","organization":"Chorale Les Voix du Lavoir","language":"fr"}),
("f41", "docx", """# Manual de uso: horno de cerámica H-40

Talleres Barro Vivo, edición del 28 de octubre de 2025

1. Cargue el horno con las piezas completamente secas.
2. No abra la puerta por encima de 200 grados.

Redactado por Ing. Téc. Sebastián Urrutia
""", {"title":"Manual de uso: horno de cerámica H-40","authors":["Sebastián Urrutia"],"date":"2025-10-28","doc_type":"manual","organization":"Talleres Barro Vivo","language":"es"}),
("f42", "odt", """# Comunicato stampa

**La Biblioteca Civica di Montefiore apre la sera**

Montefiore, 4 novembre 2025

Da dicembre la Biblioteca Civica di Montefiore resterà aperta fino alle 22 il martedì e il giovedì.

«Lo chiedevano gli studenti», ha detto l'assessore Ginevra Baldassarri.

Ufficio stampa: Prof.ssa Loredana Micheletti
""", {"title":"La Biblioteca Civica di Montefiore apre la sera","authors":["Loredana Micheletti"],"date":"2025-11-04","doc_type":"press_release","organization":"Biblioteca Civica di Montefiore","language":"it"}),
("f43", "pdf", """# Verslag van de schouw

Waterschap De Lage Landen, 11 november 2025

De sloten langs de Polderweg zijn op orde. Bij twee percelen moet het riet nog worden gemaaid.

Opgesteld door ing. Wouter Dijkgraaf

Gezien: dijkgraaf Annelies Verbrugge
""", {"title":"Verslag van de schouw","authors":["Wouter Dijkgraaf", "Annelies Verbrugge"],"date":"2025-11-11","doc_type":"report","organization":"Waterschap De Lage Landen","language":"nl"}),
("f44", "html", """# Aviso aos utentes

Centro de Saúde de Alcoutim

18 de novembro de 2025

A vacinação contra a gripe decorre às terças e quintas, das 9 às 12 horas, sem marcação.

A direção
""", {"title":"Aviso aos utentes","authors":[],"date":"2025-11-18","doc_type":"other","organization":"Centro de Saúde de Alcoutim","language":"pt"}),
("f45", "docx", """# Minutes of the allotment society AGM

Brookfield Allotment Society, 25 November 2025

Present: Alderman Clive Rushworth (chair), Hattie Nwosu, Prince Adeyemi, Lena Fairbairn

1. Rents rise by two pounds a plot.
2. The water trough at the north gate will be replaced.

Recorded by Prince Adeyemi, secretary.
""", {"title":"Minutes of the allotment society AGM","authors":["Prince Adeyemi"],"date":"2025-11-25","doc_type":"minutes","organization":"Brookfield Allotment Society","language":"en"}),
("f46", "odt", """# Memo

**To:** Deck crew
**From:** First Officer Ingrid Solheim-Bax
**Date:** 2 December 2025
**Subject:** Winter mooring lines

Double the stern lines whenever the forecast exceeds force 7.

Skerry Line Ferries
""", {"title":"Winter mooring lines","authors":["Ingrid Solheim-Bax"],"date":"2025-12-02","doc_type":"memo","organization":"Skerry Line Ferries","language":"en"}),
("f47", "pdf", """# Gutachten zum Baumbestand im Stadtpark

Auftraggeber: Stadt Wiesental

Datum: 9. Dezember 2025

Von 212 Bäumen sind 9 nicht mehr standsicher und sollten bis Februar gefällt werden.

Forstassessor Benno Ruckdeschel

Baumbüro Ruckdeschel
""", {"title":"Gutachten zum Baumbestand im Stadtpark","authors":["Benno Ruckdeschel"],"date":"2025-12-09","doc_type":"report","organization":"Baumbüro Ruckdeschel","language":"de"}),
("f48", "html", """# Communiqué de presse

**La Ludothèque de Kerlouan déménage**

Kerlouan, le 16 décembre 2025

La Ludothèque de Kerlouan s'installera en janvier dans l'ancienne école.

« Nous triplons la surface », se réjouit la présidente Gwenaëlle Le Bihan.

Contact presse : Yann Cariou
""", {"title":"La Ludothèque de Kerlouan déménage","authors":["Yann Cariou"],"date":"2025-12-16","doc_type":"press_release","organization":"Ludothèque de Kerlouan","language":"fr"}),
]
