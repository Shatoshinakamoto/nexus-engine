"""NTI-152 held-out set 7: 48 fictional documents for the front-matter gate, written 2026-12-22 by a separate writer from a short brief, without access to the rules or earlier sets, and committed before any NTI-152 code or run. The gate runs on it once.

Each entry is (id, container format, document text in Markdown, expected answers).

Answer conventions:
- title: the heading or subject line as written. When the heading only names the
  kind of document ("Press release", "Memo") and a headline or subject line
  follows, that headline or subject is the title, without its label.
- authors: the people who wrote, signed, issued or approved the document, or are
  its named contact person. Given and family names only, exactly as written,
  without honorifics, titles, ranks, degrees or roles. Never a company,
  department or mailbox. Never people who are only quoted, addressed, attending,
  chairing or mentioned. [] if there is none. In order of appearance.
- date: the document's own date as YYYY-MM-DD, or None if it gives no full date.
- doc_type: one of memo, letter, report, invoice, minutes, paper, press_release,
  policy, manual, other (newsletters, notices and bulletins are "other").
- organization: the issuing organisation, name only, exactly as written and
  without a leading article; None if there is none.
- language: ISO 639-1 code.

Security: static data only; no real people, addresses or contact details (CWE-359).
"""

DOCS = [
("g01", "docx", """# Memorandum

**To:** All depot supervisors

**From:** Rosalind Achterberg, Fleet Operations

**Date:** 14 October 2025

**Subject:** Winter tyre changeover schedule

Changeover starts on Monday 3 November at the Harrow Lane depot and moves to Kestrel Road the week after. Vans that cover the hill routes go first.

Please send me your list of vehicles by Friday 24 October. Include the registration, current mileage and any warning lights the drivers have reported. Tomasz Wrona in the workshop will confirm each slot by phone.

Vehicles that miss their slot will stay off the road until they are done, so plan cover early.

Tidewell Parcel Services
""", {"title": "Winter tyre changeover schedule", "authors": ["Rosalind Achterberg"], "date": "2025-10-14", "doc_type": "memo", "organization": "Tidewell Parcel Services", "language": "en"}),

("g02", "odt", """Baugenossenschaft Lindenhang eG

Verwaltung Bestand

Frau Hatice Demirel

Lindenhang 14, 2. OG links

Musterstadt, 6. März 2025

**Modernisierung der Heizungsanlage in Ihrem Haus**

Sehr geehrte Frau Demirel,

wie in der Hausversammlung angekündigt, erneuern wir ab dem 12. Mai die Heizungsanlage im Haus Lindenhang 14. Die Arbeiten dauern voraussichtlich drei Wochen. In dieser Zeit steht Ihnen warmes Wasser nur eingeschränkt zur Verfügung.

Für den Austausch der Thermostate benötigen die Handwerker einmalig Zutritt zu Ihrer Wohnung. Den genauen Termin teilen wir Ihnen spätestens zehn Tage vorher durch Aushang mit.

Eine Mieterhöhung ist mit dieser Maßnahme nicht verbunden.

Mit freundlichen Grüßen

Jochen Pfeilsticker

Leiter Technik
""", {"title": "Modernisierung der Heizungsanlage in Ihrem Haus", "authors": ["Jochen Pfeilsticker"], "date": "2025-03-06", "doc_type": "letter", "organization": "Baugenossenschaft Lindenhang eG", "language": "de"}),

("g03", "pdf", """# Footbridge Condition Survey: Alder Brook Crossing

Prepared for Marlowe Parish Council by Penhallow Structural Ltd

Survey team: Imogen Tregear and Devraj Nambiar

Report issued 28 August 2024

## 1. Scope

We inspected the timber footbridge at Alder Brook on 13 August 2024. The visit covered the deck, handrails, main beams and both abutments. No material was removed for testing.

## 2. Findings

| Element | Condition | Priority |
|---|---|---|
| Deck boards | Six boards soft at the ends | High |
| Handrail, east side | Two loose posts | High |
| Main beams | Sound, surface algae only | Low |
| Abutments | Minor scour on north bank | Medium |

## 3. Recommendations

1. Replace the six deck boards before the end of October.
2. Refix the handrail posts with galvanised bolts.
3. Place stone at the north abutment and check it again after the winter.

The bridge can stay open to walkers. We advise against its use by horses until items 1 and 2 are complete.
""", {"title": "Footbridge Condition Survey: Alder Brook Crossing", "authors": ["Imogen Tregear", "Devraj Nambiar"], "date": "2024-08-28", "doc_type": "report", "organization": "Penhallow Structural Ltd", "language": "en"}),

("g04", "html", """**COMMUNIQUÉ DE PRESSE**

# La Fromagerie des Trois Combes ouvre un atelier pédagogique

*Valmorin, le 22 mai 2025* – La Fromagerie des Trois Combes accueillera dès le 14 juin les écoles et les familles dans un nouvel atelier de 120 m². Les visiteurs y découvriront toutes les étapes de fabrication, du caillage à l'affinage.

« Nous voulions montrer un métier que les enfants ne voient plus », explique Bérengère Lacaussade, présidente de la coopérative. Le chantier a duré sept mois et a mobilisé cinq artisans de la vallée.

L'atelier sera ouvert du mercredi au samedi. L'entrée est gratuite pour les moins de douze ans.

**À propos**

Fondée en 1987, la coopérative réunit 23 éleveurs et produit chaque année 310 tonnes de fromage.

**Contact presse :** Idriss Benhaddou, presse@troiscombes.example
""", {"title": "La Fromagerie des Trois Combes ouvre un atelier pédagogique", "authors": ["Idriss Benhaddou"], "date": "2025-05-22", "doc_type": "press_release", "organization": "Fromagerie des Trois Combes", "language": "fr"}),

("g05", "docx", """# Acta de la reunión ordinaria de la Junta Directiva

**Asociación de Vecinos El Molinar**

En el local social, a 11 de febrero de 2025, se reúne la Junta Directiva a las 19:30 horas.

**Asistentes:** Encarnación Vidal Rueda (presidenta), Lorenzo Mansilla, Aicha Bouzid, Fermín Olarte (secretario)

**Excusa su ausencia:** Piedad Carrascosa

**Orden del día**

1. Lectura y aprobación del acta anterior
2. Estado de cuentas
3. Fiestas de primavera
4. Ruegos y preguntas

**Acuerdos**

- El acta anterior se aprueba sin cambios.
- Lorenzo Mansilla presenta las cuentas. El saldo a 31 de enero es de 4.218,60 euros.
- Se acuerda pedir tres presupuestos para el escenario. Aicha Bouzid se encarga de ello.
- Se solicitará al Ayuntamiento la poda de los plátanos de la calle Mayor.

Sin más asuntos que tratar, se levanta la sesión a las 21:05 horas, de lo que doy fe como secretario.

Fdo.: Fermín Olarte
""", {"title": "Acta de la reunión ordinaria de la Junta Directiva", "authors": ["Fermín Olarte"], "date": "2025-02-11", "doc_type": "minutes", "organization": "Asociación de Vecinos El Molinar", "language": "es"}),

("g06", "odt", """**Officina Grafica Serravalle S.n.c.**

Stampa offset e digitale

# Fattura n. 118/2025

Data: 17/04/2025

Spett.le Teatro Comunale di Borgoforte

| Descrizione | Quantità | Prezzo unitario | Importo |
|---|---|---|---|
| Locandine 70x100, quadricromia | 150 | € 1,40 | € 210,00 |
| Programmi di sala, 16 pagine | 600 | € 0,85 | € 510,00 |
| Consegna | 1 | € 25,00 | € 25,00 |

Imponibile: € 745,00

IVA 22%: € 163,90

**Totale da pagare: € 908,90**

Pagamento a 30 giorni data fattura tramite bonifico bancario. Si prega di indicare il numero della fattura nella causale.
""", {"title": "Fattura n. 118/2025", "authors": [], "date": "2025-04-17", "doc_type": "invoice", "organization": "Officina Grafica Serravalle S.n.c.", "language": "it"}),

("g07", "pdf", """# Shade Cloth Density and Bolting in Late-Sown Lettuce

Oluwaseun Fakorede¹, Marit Lindqvist² and Paul J. Castellane¹

¹ Greyfield Institute of Horticulture

² Independent researcher

Published 3 June 2024

## Abstract

Lettuce sown after midsummer often bolts before it reaches market size. We compared three shade cloth densities (0, 30 and 50 percent) on two cultivars over two seasons. Shade of 30 percent delayed bolting by nine days on average and did not reduce head weight. Shade of 50 percent delayed bolting by eleven days but cut head weight by a fifth.

**Keywords:** lettuce, bolting, shade, heat stress

## 1. Introduction

Growers in warm inland valleys lose part of the late crop each year. Earlier work by Hollis and Brandt (2016) linked bolting to night temperature, but gave no advice on shade.

## 2. Methods

Plots of 4 by 1.2 metres were laid out in a randomised block design with four replicates. Cloth was fixed 90 cm above the bed from sowing until harvest.

## 3. Conclusion

A 30 percent cloth is a cheap and practical choice for late sowings.

## Acknowledgements

We thank Winifred Osei for her help in the field.
""", {"title": "Shade Cloth Density and Bolting in Late-Sown Lettuce", "authors": ["Oluwaseun Fakorede", "Marit Lindqvist", "Paul J. Castellane"], "date": "2024-06-03", "doc_type": "paper", "organization": "Greyfield Institute of Horticulture", "language": "en"}),

("g08", "html", """# Buurtbrief De Vlinderhof

Voorjaar 2025

Beste buren,

De dagen worden langer en dat merk je in de tuin. In deze brief lees je wat er de komende weken te doen is.

## Plantjesmarkt

Op zaterdag 10 mei ruilen we weer stekjes en zaailingen op het plein. De koffie staat klaar vanaf tien uur. Heb je een klaptafel over? Neem hem mee.

## Nieuwe regentonnen

Dankzij een bijdrage van de gemeente staan er nu drie regentonnen naast de schuur. Gebruik dit water voor de bakken, niet om te drinken.

## Even voorstellen

Sinds januari helpt Soufiane Amrani mee met de kinderclub op woensdag. Hij woont in de Meidoornstraat en is gek op pompoenen.

Tot ziens in de tuin!

Bewonersvereniging De Vlinderhof
""", {"title": "Buurtbrief De Vlinderhof", "authors": [], "date": None, "doc_type": "other", "organization": "Bewonersvereniging De Vlinderhof", "language": "nl"}),

("g09", "docx", """Cooperativa Agrícola Vale do Sabugueiro

# Política de Utilização de Viaturas

| Versão | Data | Aprovado por |
|---|---|---|
| 2.0 | 9 de setembro de 2024 | Graça Tavares Monteiro, Diretora-Geral |

## 1. Objetivo

Esta política define as regras para o uso das viaturas da cooperativa por trabalhadores e colaboradores.

## 2. Regras gerais

- As viaturas destinam-se apenas a deslocações de serviço.
- O condutor deve ter carta de condução válida e registar os quilómetros no livro de bordo.
- É proibido fumar no interior das viaturas.

## 3. Acidentes e avarias

Em caso de acidente, o condutor contacta de imediato o responsável da frota e preenche a declaração amigável. Nenhuma reparação pode ser feita sem autorização escrita.

## 4. Incumprimento

O incumprimento destas regras pode dar origem a processo disciplinar.
""", {"title": "Política de Utilização de Viaturas", "authors": ["Graça Tavares Monteiro"], "date": "2024-09-09", "doc_type": "policy", "organization": "Cooperativa Agrícola Vale do Sabugueiro", "language": "pt"}),

("g10", "odt", """# Corvane KT-40 Label Printer: Quick Start Guide

Corvane Devices Inc.

Document revision C

## In the box

- Printer
- Power adapter
- USB cable
- One roll of 50 mm labels

## Load the labels

1. Press the two side tabs and lift the lid.
2. Drop the roll in with the printed side facing up.
3. Pull about 5 cm of paper past the cutter and close the lid until it clicks.

## Print a test label

Hold the FEED button for three seconds. The printer prints its firmware version and the current settings.

## Status light

| Light | Meaning |
|---|---|
| Steady green | Ready |
| Blinking amber | Out of labels |
| Steady red | Lid open or print head too hot |

**Warning:** The print head gets hot. Let it cool for ten minutes before you clean it.
""", {"title": "Corvane KT-40 Label Printer: Quick Start Guide", "authors": [], "date": None, "doc_type": "manual", "organization": "Corvane Devices Inc.", "language": "en"}),

("g11", "pdf", """Clinique vétérinaire des Ormeaux

Saint-Aubry, le 3 décembre 2024

Monsieur Anatole Quéméneur

**Objet : rappel de vaccination de votre chienne Pistache**

Monsieur,

D'après notre dossier, le dernier vaccin de Pistache date du 18 décembre 2023. Le rappel annuel est donc à prévoir avant la fin du mois.

Nous vous invitons à prendre rendez-vous auprès de l'accueil, du lundi au samedi matin. Pensez à apporter le carnet de santé. Si Pistache a été vaccinée ailleurs, il suffit de nous envoyer une copie du certificat.

Lors de la visite, nous vérifierons aussi son poids et l'état de ses dents, sans supplément.

Je vous prie d'agréer, Monsieur, l'expression de mes salutations distinguées.

Dr Solène Marchadour

Vétérinaire
""", {"title": "rappel de vaccination de votre chienne Pistache", "authors": ["Solène Marchadour"], "date": "2024-12-03", "doc_type": "letter", "organization": "Clinique vétérinaire des Ormeaux", "language": "fr"}),

("g12", "html", """# Jahresbericht 2024 der Stadtbücherei Oberwalden

Stand: 31. Januar 2025

Verfasst von Dr. Gesine Tillmanns (Leitung) und Emre Yıldırım (Kinder- und Jugendbibliothek)

## Überblick

Im Berichtsjahr zählte die Bücherei 48.210 Besuche, das sind sechs Prozent mehr als 2023. Die Zahl der aktiven Ausweise stieg auf 5.934.

## Ausleihen

| Bereich | 2023 | 2024 |
|---|---|---|
| Romane | 31.440 | 32.015 |
| Sachbücher | 18.902 | 17.655 |
| Kindermedien | 40.118 | 44.870 |
| E-Medien | 9.760 | 12.301 |

## Veranstaltungen

Besonders gut besucht war die Lesung der Autorin Friederike Santner im November mit 140 Gästen. Der Vorlesekreis fand an 41 Samstagen statt.

## Ausblick

Für 2025 ist die Erneuerung der Rückgabestation geplant. Die Mittel sind im Haushalt der Stadt eingestellt.
""", {"title": "Jahresbericht 2024 der Stadtbücherei Oberwalden", "authors": ["Gesine Tillmanns", "Emre Yıldırım"], "date": "2025-01-31", "doc_type": "report", "organization": "Stadtbücherei Oberwalden", "language": "de"}),

("g13", "docx", """**MEMO**

Aan: alle medewerkers magazijn

Van: Joost van der Kemp

Datum: 19 juni 2025

Betreft: Aangepaste werktijden tijdens de hitte

Volgende week wordt het in de hal waarschijnlijk warmer dan 30 graden. Daarom geldt van maandag 23 tot en met vrijdag 27 juni een tropenrooster:

- start om 6.00 uur, einde om 14.30 uur
- elk uur tien minuten extra pauze in de gekoelde kantine
- geen werk op de bovenste stellingen na 12.00 uur

Lukt de vroege start niet, bijvoorbeeld door kinderopvang, bespreek dat dan met je teamleider. Water en ijs staan bij de ingang.

Alvast bedankt voor jullie medewerking.

Groothandel Ruitenberg B.V.
""", {"title": "Aangepaste werktijden tijdens de hitte", "authors": ["Joost van der Kemp"], "date": "2025-06-19", "doc_type": "memo", "organization": "Groothandel Ruitenberg B.V.", "language": "nl"}),

("g14", "odt", """# Notice of Planned Water Interruption

**Brackenmoor Water Trust**

Posted: September 8, 2025

We will replace a valve on the Quarry Street main on **Thursday, September 18, 2025**, between 9:00 a.m. and 3:00 p.m. Homes and businesses on these streets will have no water during that time:

- Quarry Street, numbers 2 to 88
- Fenner Close
- The lower half of Saddler's Way

**What you should do**

Fill a few jugs the evening before. Turn off washing machines and dishwashers. When the water returns it may look cloudy for a short while; run the cold tap until it is clear.

If you depend on water for a medical reason, tell us before September 15 and we will bring bottled water to your door. Speak to Nkechi Umeadi on the customer desk.
""", {"title": "Notice of Planned Water Interruption", "authors": ["Nkechi Umeadi"], "date": "2025-09-08", "doc_type": "other", "organization": "Brackenmoor Water Trust", "language": "en"}),

("g15", "pdf", """# INVOICE

Larkspur & Dunne Event Hire

Invoice number: LD-20417

Invoice date: 27 January 2026

Payment due: 26 February 2026

**Bill to:** Hathersby Choral Society, attn. Mrs Philippa Goodenough

| Item | Qty | Rate | Amount |
|---|---|---|---|
| Folding chairs, 2 days | 120 | £1.10 | £132.00 |
| Staging, 6 x 4 m | 1 | £240.00 | £240.00 |
| Delivery and collection | 1 | £65.00 | £65.00 |

Subtotal: £437.00

VAT at 20%: £87.40

**Total due: £524.40**

Questions about this invoice? Your contact is Callum Strachan in our accounts office.

Thank you for your business.
""", {"title": "INVOICE", "authors": ["Callum Strachan"], "date": "2026-01-27", "doc_type": "invoice", "organization": "Larkspur & Dunne Event Hire", "language": "en"}),

("g16", "html", """# Regolamento interno per il lavoro da remoto

Consorzio Turistico Alta Valdargine

In vigore dal 1° luglio 2025

## Art. 1 – Destinatari

Il presente regolamento si applica a tutto il personale d'ufficio, a tempo pieno e parziale.

## Art. 2 – Giornate consentite

Ogni dipendente può lavorare da remoto fino a due giornate alla settimana, previo accordo con il proprio responsabile. Il mercoledì è sempre giornata in presenza.

## Art. 3 – Strumenti

Il Consorzio fornisce il computer portatile. Non è consentito salvare documenti di lavoro su dispositivi personali.

## Art. 4 – Reperibilità

Il dipendente è reperibile dalle 9.30 alle 12.30 e dalle 14.30 alle 16.30. Fuori da queste fasce vale il diritto alla disconnessione.

## Art. 5 – Revoca

L'accordo può essere revocato da entrambe le parti con un preavviso di quindici giorni.
""", {"title": "Regolamento interno per il lavoro da remoto", "authors": [], "date": "2025-07-01", "doc_type": "policy", "organization": "Consorzio Turistico Alta Valdargine", "language": "it"}),

("g17", "docx", """**Ravensmoor Community Theatre**

12 November 2025

Dear Mr. Abernathy,

**Your donation of stage lighting**

Thank you for the eight lamps and the control desk you brought to the theatre last week. Our technician, Yusuf Karimi, has tested everything and all but one lamp work perfectly.

The lights will be used for the first time in our winter show, which opens on 5 December. We would love to have you there as our guest, and I have put two seats aside in your name.

With your permission we would also like to thank you in the printed programme. Just let me know how you would like your name to appear.

With warm regards,

Beatrix Llewellyn-Shaw

Chair of the Trustees
""", {"title": "Your donation of stage lighting", "authors": ["Beatrix Llewellyn-Shaw"], "date": "2025-11-12", "doc_type": "letter", "organization": "Ravensmoor Community Theatre", "language": "en"}),

("g18", "odt", """# Protokoll der Mitgliederversammlung

Kleingartenverein Sonnenwinkel e. V.

**Datum:** 05.04.2025, 15:00 bis 17:10 Uhr

**Ort:** Vereinsheim

**Versammlungsleitung:** Rüdiger Hampel

**Protokoll:** Swetlana Kunz

**Anwesend:** 37 stimmberechtigte Mitglieder

## TOP 1 Begrüßung

Herr Hampel eröffnet die Versammlung und stellt die Beschlussfähigkeit fest.

## TOP 2 Kassenbericht

Der Kassenwart Detlef Osterkamp berichtet über Einnahmen von 11.480 Euro und Ausgaben von 9.932 Euro. Die Kassenprüfer haben keine Einwände. Der Vorstand wird bei zwei Enthaltungen entlastet.

## TOP 3 Wasserleitung

Die Versammlung beschließt mit 31 zu 4 Stimmen, die Leitung im Nordteil im Herbst zu erneuern.

## TOP 4 Verschiedenes

Das Sommerfest findet am 12. Juli statt. Freiwillige tragen sich bitte in die Liste am Vereinsheim ein.
""", {"title": "Protokoll der Mitgliederversammlung", "authors": ["Swetlana Kunz"], "date": "2025-04-05", "doc_type": "minutes", "organization": "Kleingartenverein Sonnenwinkel e. V.", "language": "de"}),

("g19", "pdf", """# Reutilização de borras de café na produção de cogumelos: um estudo em pequena escala

**Helena Quaresma Pinto, Baltazar Nhantumbo**

Escola Superior Agrária de Monte Raso

15 de março de 2024

**Resumo.** As borras de café são um resíduo abundante nas cidades. Neste trabalho avaliamos o seu uso como substrato para o cultivo do cogumelo-ostra. Foram testadas três misturas de borras e palha. A mistura com 60% de borras deu a maior colheita, com 410 g por saco de 2 kg.

**Palavras-chave:** cogumelo-ostra, resíduos orgânicos, economia circular

## 1. Introdução

Um café de bairro produz em média quatro quilos de borras por dia. A maior parte acaba no lixo comum.

## 2. Material e métodos

As borras foram recolhidas em cinco cafés e usadas no prazo de 24 horas. Cada mistura foi repetida em doze sacos, mantidos a 21 °C.

## 3. Resultados

As misturas com mais de 80% de borras apresentaram contaminação por bolores em metade dos sacos.

## 4. Conclusões

O método é viável para hortas comunitárias, desde que as borras sejam frescas.
""", {"title": "Reutilização de borras de café na produção de cogumelos: um estudo em pequena escala", "authors": ["Helena Quaresma Pinto", "Baltazar Nhantumbo"], "date": "2024-03-15", "doc_type": "paper", "organization": "Escola Superior Agrária de Monte Raso", "language": "pt"}),

("g20", "html", """## FOR IMMEDIATE RELEASE

# Solenne Bikes Recalls 1,200 Child Seats Over Loose Buckle

PORT ELLERY, April 2, 2025 – Solenne Bikes today announced a voluntary recall of its Pip child seat sold between August 2024 and February 2025. In a small number of seats the harness buckle can open under load. No injuries have been reported.

"Parents trust us with the most important passenger they have," said chief executive Marguerite Oyelaran. "We would rather replace every seat than take a chance."

Owners should stop using the seat at once. A free replacement can be collected from any dealer. No receipt is needed.

The affected seats carry a serial number that starts with PP24. The number is on the underside of the seat shell.

### About Solenne Bikes

Solenne Bikes designs and builds family bicycles and has 85 employees.

### Media contact

Dashiell Ferro

media@solennebikes.example

###
""", {"title": "Solenne Bikes Recalls 1,200 Child Seats Over Loose Buckle", "authors": ["Dashiell Ferro"], "date": "2025-04-02", "doc_type": "press_release", "organization": "Solenne Bikes", "language": "en"}),

("g21", "docx", """Fundación Ribera Viva

# Informe de seguimiento: limpieza del río Tarambel

Segundo trimestre de 2025

**Elaborado por:** Nuria Escandell Pons

**Fecha de entrega:** 8 de julio de 2025

## Resumen

Entre abril y junio se celebraron seis jornadas de limpieza con un total de 214 voluntarios. Se retiraron 3,1 toneladas de residuos, sobre todo plásticos y restos de obra.

## Resultados por tramo

| Tramo | Jornadas | Residuos (kg) |
|---|---|---|
| Puente Viejo | 2 | 1.240 |
| La Alameda | 3 | 1.395 |
| Azud del Molino | 1 | 465 |

## Incidencias

La jornada del 17 de mayo se suspendió por lluvia y se repitió una semana después. El técnico municipal, Hugo Barrientos, autorizó el acceso con vehículo al tramo de La Alameda.

## Próximos pasos

- Instalar dos carteles informativos.
- Repetir el análisis del agua en septiembre.
""", {"title": "Informe de seguimiento: limpieza del río Tarambel", "authors": ["Nuria Escandell Pons"], "date": "2025-07-08", "doc_type": "report", "organization": "Fundación Ribera Viva", "language": "es"}),

("g22", "odt", """# Note de service

**Émetteur :** Direction des ressources humaines

**Destinataires :** ensemble du personnel

**Date :** 26/09/2025

**Objet :** Campagne de vaccination contre la grippe

La campagne annuelle se déroulera du 13 au 24 octobre dans la salle Magnolia. La vaccination est gratuite et facultative. Elle a lieu pendant le temps de travail.

Pour vous inscrire, choisissez un créneau sur la feuille affichée à l'accueil de votre site. Prévoyez une quinzaine de minutes, temps de repos compris.

L'infirmière du travail, Mme Coralie Dussart, sera présente tous les matins. Les personnes ayant déjà fait une réaction à un vaccin sont priées de lui en parler avant l'injection.

Verrerie Montclaron SA
""", {"title": "Campagne de vaccination contre la grippe", "authors": [], "date": "2025-09-26", "doc_type": "memo", "organization": "Verrerie Montclaron SA", "language": "fr"}),

("g23", "pdf", """# Bedienungsanleitung Dampfgarer Vaporetta 300

Hersteller: Kessler & Brandau Hausgeräte GmbH

Ausgabe 04/2024

## Sicherheitshinweise

- Das Gerät nur auf einer ebenen, hitzefesten Fläche aufstellen.
- Beim Öffnen des Deckels tritt heißer Dampf aus. Topflappen verwenden.
- Netzstecker ziehen, bevor Sie das Gerät reinigen.

## Erste Inbetriebnahme

1. Alle Schutzfolien entfernen und die Einsätze mit warmem Wasser spülen.
2. Den Tank bis zur Markierung MAX mit Leitungswasser füllen.
3. Das Gerät einmal zehn Minuten leer laufen lassen.

## Garzeiten

| Lebensmittel | Menge | Zeit |
|---|---|---|
| Brokkoli | 400 g | 9 Minuten |
| Kartoffeln, geviertelt | 500 g | 22 Minuten |
| Lachsfilet | 300 g | 12 Minuten |

## Entkalken

Leuchtet die gelbe Lampe, füllen Sie den Tank mit einer Mischung aus Wasser und Zitronensäure und starten das Programm CALC.
""", {"title": "Bedienungsanleitung Dampfgarer Vaporetta 300", "authors": [], "date": None, "doc_type": "manual", "organization": "Kessler & Brandau Hausgeräte GmbH", "language": "de"}),

("g24", "html", """**Comune di Pietralunga sul Lario**

Ufficio Tecnico

# Avviso di chiusura temporanea di Via dei Tigli

Si informa la cittadinanza che Via dei Tigli resterà chiusa al traffico dalle ore 8.00 di lunedì 17 novembre alle ore 18.00 di mercoledì 19 novembre 2025, per il rifacimento dell'asfalto.

Durante i lavori:

- i residenti potranno accedere a piedi in ogni momento;
- la fermata dell'autobus è spostata in Piazza Garofalo;
- la raccolta dei rifiuti avverrà regolarmente la sera precedente.

Si raccomanda di rimuovere i veicoli in sosta entro le ore 7.30 del 17 novembre. I veicoli rimasti saranno spostati a spese del proprietario.

Pietralunga, 5 novembre 2025

Il Responsabile dell'Ufficio Tecnico

Geom. Ottavio Belluschi
""", {"title": "Avviso di chiusura temporanea di Via dei Tigli", "authors": ["Ottavio Belluschi"], "date": "2025-11-05", "doc_type": "other", "organization": "Comune di Pietralunga sul Lario", "language": "it"}),

("g25", "docx", """# Factuur 2025-0093

**Hoveniersbedrijf Groenewoud**

Factuurdatum: 30 mei 2025

Vervaldatum: 13 juni 2025

Aan: Basisschool De Regenboog, t.a.v. mevrouw Schuurmans

| Omschrijving | Uren/aantal | Tarief | Bedrag |
|---|---|---|---|
| Snoeien haag en bomen | 6 uur | € 48,00 | € 288,00 |
| Afvoer groenafval | 1 | € 60,00 | € 60,00 |
| Houtsnippers, per m³ | 3 | € 35,00 | € 105,00 |

Totaal exclusief btw: € 453,00

Btw 21%: € 95,13

**Te betalen: € 548,13**

Wij verzoeken u het bedrag binnen veertien dagen over te maken onder vermelding van het factuurnummer.

Met vriendelijke groet,

Wietske Groenewoud
""", {"title": "Factuur 2025-0093", "authors": ["Wietske Groenewoud"], "date": "2025-05-30", "doc_type": "invoice", "organization": "Hoveniersbedrijf Groenewoud", "language": "nl"}),

("g26", "odt", """Santa Comba, 21 de janeiro de 2025

Exma. Senhora

Dra. Leonor Figueiral

Diretora do Agrupamento de Escolas da Ribeira Alta

**Assunto: Pedido de cedência do pavilhão desportivo**

Exma. Senhora Diretora,

O Clube de Andebol Os Falcões vem por este meio solicitar a cedência do pavilhão da escola nas noites de terça e quinta-feira, entre as 20h00 e as 22h00, de fevereiro a junho.

O nosso pavilhão está em obras depois das infiltrações de dezembro e temos 46 atletas jovens sem local para treinar. O clube assume os custos de limpeza e de eletricidade e apresenta seguro de responsabilidade civil.

Ficamos ao dispor para uma reunião na data que lhe for mais conveniente.

Com os melhores cumprimentos,

Valdemar Assunção (Presidente)

Rita Colaço (Tesoureira)
""", {"title": "Pedido de cedência do pavilhão desportivo", "authors": ["Valdemar Assunção", "Rita Colaço"], "date": "2025-01-21", "doc_type": "letter", "organization": "Clube de Andebol Os Falcões", "language": "pt"}),

("g27", "pdf", """# Visitor and Contractor Access Policy

**Organisation:** Thistledown Hospice

**Version:** 3.1

**Approved by:** Ngaio Whitcombe, Chief Executive

**Approval date:** 16 May 2025

**Next review:** May 2027

## Purpose

Patients and families need calm, privacy and safety. This policy explains how we welcome visitors and how contractors gain access to the building.

## Visitors

1. Visitors are welcome at any hour. After 9 p.m. they use the night bell.
2. Every visitor signs the book at reception.
3. Children under 14 must be with an adult.

## Contractors

Contractors report to the facilities office, show photo identification and wear a yellow badge. They may not enter patient rooms without a member of staff.

## Breaches

Staff should challenge anyone without a badge politely and report concerns to the duty manager on the same shift.
""", {"title": "Visitor and Contractor Access Policy", "authors": ["Ngaio Whitcombe"], "date": "2025-05-16", "doc_type": "policy", "organization": "Thistledown Hospice", "language": "en"}),

("g28", "html", """# Nota de prensa

## El festival Cuerdas al Sur reunirá a 40 guitarristas en Almorada

Almorada, 29 de agosto de 2025. La séptima edición del festival Cuerdas al Sur se celebrará del 9 al 12 de octubre en tres escenarios de la ciudad. Participarán 40 guitarristas de nueve países.

La programación incluye conciertos nocturnos, clases magistrales y un concurso para menores de 18 años. El concierto inaugural correrá a cargo de la guitarrista Jimena Altolaguirre.

«Queremos que la guitarra salga del teatro y llegue a los barrios», señala el director del festival, Casto Peñalver.

Las entradas estarán a la venta desde el 5 de septiembre, con precios de 8 a 22 euros. Los conciertos en la plaza del Pósito son gratuitos.

Organiza: Asociación Cultural Sexta Cuerda
""", {"title": "El festival Cuerdas al Sur reunirá a 40 guitarristas en Almorada", "authors": [], "date": "2025-08-29", "doc_type": "press_release", "organization": "Asociación Cultural Sexta Cuerda", "language": "es"}),

("g29", "docx", """**Pinecrest Condominium Association**

# Board Meeting Minutes – March 18, 2025

**Present:** Harlan Voss (President), Delphine Okafor (Treasurer), Ruth Ann Pettibone, Minh Tran

**Absent:** Gordon Slate

**Guest:** Carla Espinoza, Summit Roofing

The meeting was called to order at 6:32 p.m. by Harlan Voss.

**1. Minutes of February 18.** Approved as written.

**2. Treasurer's report.** The operating account stands at $38,415. Three units are more than 60 days late on dues. Delphine will send reminders.

**3. Roof repair.** Ms. Espinoza explained two options for Building B. Motion by Minh Tran to accept the full replacement at $61,200. Seconded by Ruth Ann Pettibone. Passed 4–0.

**4. Dog waste.** Two more bag stations will go in near the pond.

The meeting adjourned at 7:48 p.m. Next meeting: April 15.

Respectfully submitted,

Ruth Ann Pettibone, Secretary
""", {"title": "Board Meeting Minutes – March 18, 2025", "authors": ["Ruth Ann Pettibone"], "date": "2025-03-18", "doc_type": "minutes", "organization": "Pinecrest Condominium Association", "language": "en"}),

("g30", "odt", """# Le bruit nocturne dans les centres-bourgs : mesurer pour mieux dialoguer

par Aurélien Keravec et Mame Diarra Seck

Laboratoire Acoustique et Territoires

## Résumé

Les plaintes liées au bruit nocturne augmentent dans les petites communes. Nous avons installé douze capteurs dans trois bourgs pendant huit semaines. Les niveaux mesurés dépassent 55 dB(A) lors de 17 % des nuits, surtout le week-end. La présentation publique des mesures a réduit le nombre de plaintes d'un tiers.

**Mots-clés :** bruit, voisinage, mesure participative

## 1. Contexte

Le débat sur le bruit oppose souvent riverains et commerçants, sans données partagées.

## 2. Méthode

Les capteurs ont été placés à quatre mètres de hauteur. Aucun enregistrement sonore n'a été conservé ; seuls les niveaux ont été relevés.

## 3. Discussion

La mesure ne règle pas le conflit, mais elle permet de parler des mêmes faits.

## Référence

Tournemire, L. (2019). *Écouter la nuit*. Éditions du Pas.
""", {"title": "Le bruit nocturne dans les centres-bourgs : mesurer pour mieux dialoguer", "authors": ["Aurélien Keravec", "Mame Diarra Seck"], "date": None, "doc_type": "paper", "organization": "Laboratoire Acoustique et Territoires", "language": "fr"}),

("g31", "pdf", """# Relazione tecnica sul consumo energetico della sede

**Committente:** Istituto Musicale Corelliano

**Redatta da:** Studio Associato Energia Chiara

**Tecnico incaricato:** Ing. Fiammetta Rossetti Daverio

**Data:** 23 ottobre 2024

## Premessa

La presente relazione riassume i consumi della sede nel triennio 2021-2023 e propone alcuni interventi di risparmio.

## Consumi rilevati

| Anno | Elettricità (kWh) | Gas (m³) |
|---|---|---|
| 2021 | 41.300 | 9.850 |
| 2022 | 43.120 | 9.410 |
| 2023 | 44.870 | 9.660 |

## Interventi proposti

1. Sostituzione delle lampade con apparecchi a LED.
2. Installazione di valvole termostatiche nelle aule.
3. Isolamento del sottotetto.

## Conclusioni

Con i tre interventi il risparmio stimato è del 24% l'anno. L'investimento si ripaga in circa sei anni.

Firmato

Fiammetta Rossetti Daverio
""", {"title": "Relazione tecnica sul consumo energetico della sede", "authors": ["Fiammetta Rossetti Daverio"], "date": "2024-10-23", "doc_type": "report", "organization": "Studio Associato Energia Chiara", "language": "it"}),

("g32", "html", """# Volunteer Handbook for the Repair Café

Oxbridge Mills Repair Café

Written by Saoirse Hanrahan with drawings by Leopold Brandt-Nakamura

Last updated 7 February 2026

## Before you start

Arrive twenty minutes early. Put on your name badge and check that your table has a lamp, a mat and a waste tray.

## Taking in an item

1. Ask the visitor to fill in the blue card.
2. Look at the item together and agree what you will try.
3. Test mains appliances on the safety tester before you open them.

## When a repair fails

It happens to all of us. Explain what you found, tidy the parts into a bag and tell the visitor where the item can be recycled.

## Safety rules

- Never work on microwave ovens.
- Unplug everything before you open it.
- Keep drinks off the repair tables.

First aid supplies are in the red cupboard by the kitchen door.
""", {"title": "Volunteer Handbook for the Repair Café", "authors": ["Saoirse Hanrahan"], "date": "2026-02-07", "doc_type": "manual", "organization": "Oxbridge Mills Repair Café", "language": "en"}),

("g33", "docx", """# Boletín informativo n.º 27

**Cooperativa de Consumo La Espiga**

3 de octubre de 2025

## Vuelven las naranjas

A partir del día 20 recibiremos naranjas de la finca de Amparo Soriano. Se venderán en cajas de 5 y 10 kilos, con reserva previa.

## Cambio de horario

La tienda abrirá los viernes hasta las 20:30. Los sábados cerramos a las 14:00, como siempre.

## Taller de conservas

El sábado 25 aprenderemos a preparar mermelada y encurtidos. Hay 15 plazas y la inscripción cuesta 6 euros para personas socias.

## Se buscan manos

Necesitamos tres personas para el reparto de los martes. Es un turno de dos horas y se compensa con un vale de compra.

---

Redacción y contacto: Iker Zubeldia
""", {"title": "Boletín informativo n.º 27", "authors": ["Iker Zubeldia"], "date": "2025-10-03", "doc_type": "other", "organization": "Cooperativa de Consumo La Espiga", "language": "es"}),

("g34", "odt", """Quillfeather Books — Internal Memo

TO: Store managers

FROM: Anselm Prudhoe, Head of Retail

CC: Ye-jin Baek, Finance

DATE: February 23, 2026

RE: New rules for damaged stock

Since the holiday season we have written off almost twice as many books as a year ago. Many of them could have been sold at a lower price.

Starting March 2, please do the following:

1. Sort damaged books into "light" and "heavy".
2. Mark light damage down by 40 percent and shelve the books near the till.
3. Record heavy damage in the weekly sheet, with a short reason.

Do not send damaged books back to the warehouse. Publishers will credit us from a photo.

I will visit each store in March to see how it is going.
""", {"title": "New rules for damaged stock", "authors": ["Anselm Prudhoe"], "date": "2026-02-23", "doc_type": "memo", "organization": "Quillfeather Books", "language": "en"}),

("g35", "pdf", """**Stichting Muziekschool Het Kwartier**

De heer R. Boukhari

Ede-Zuid, 1 september 2025

Betreft: bevestiging van uw inschrijving voor celloles

Geachte heer Boukhari,

Hartelijk dank voor uw aanmelding. Wij bevestigen hierbij uw plaats voor celloles op maandagavond van 19.15 tot 19.45 uur. De eerste les is op 15 september.

Uw docent is Annelies Provoost. Zij neemt voor de eerste les telefonisch contact met u op over het instrument. Een huurcello kost € 18 per maand.

Het lesgeld betaalt u in drie termijnen. U kunt tot en met 6 oktober kosteloos opzeggen.

Wij wensen u veel plezier met de lessen.

Met vriendelijke groet,

namens het bestuur

Hendrik-Jan Oosterling

leerlingenadministratie
""", {"title": "bevestiging van uw inschrijving voor celloles", "authors": ["Hendrik-Jan Oosterling"], "date": "2025-09-01", "doc_type": "letter", "organization": "Stichting Muziekschool Het Kwartier", "language": "nl"}),

("g36", "html", """Menuiserie Castagnède

# Facture F-2024-311

Émise le 12 juillet 2024

**Client :** Résidence Les Glycines

| Désignation | Quantité | Prix HT | Total HT |
|---|---|---|---|
| Porte palière en chêne | 2 | 640,00 € | 1 280,00 € |
| Serrure trois points | 2 | 115,00 € | 230,00 € |
| Pose (forfait) | 1 | 380,00 € | 380,00 € |

Total HT : 1 890,00 €

TVA 10 % : 189,00 €

**Net à payer : 2 079,00 €**

Règlement par virement sous 30 jours. Passé ce délai, des pénalités de retard seront appliquées.

Votre interlocutrice : Mme Ghislaine Castagnède
""", {"title": "Facture F-2024-311", "authors": ["Ghislaine Castagnède"], "date": "2024-07-12", "doc_type": "invoice", "organization": "Menuiserie Castagnède", "language": "fr"}),

("g37", "docx", """# Richtlinie zum Umgang mit Geschenken und Einladungen

Norddeich Medizintechnik AG

Gültig für alle Beschäftigten an allen Standorten

## 1 Grundsatz

Geschenke und Einladungen dürfen geschäftliche Entscheidungen nicht beeinflussen. Schon der Anschein ist zu vermeiden.

## 2 Wertgrenzen

| Art | Grenze | Vorgehen |
|---|---|---|
| Werbegeschenke | bis 35 Euro | erlaubt |
| Geschäftsessen | bis 60 Euro je Person | erlaubt |
| Alles darüber | – | vorherige Genehmigung |

## 3 Verbotene Zuwendungen

Bargeld, Gutscheine und private Reisen dürfen niemals angenommen oder angeboten werden.

## 4 Meldung

Zuwendungen über der Wertgrenze sind innerhalb von drei Arbeitstagen zu melden.

Beschlossen und freigegeben am 27. November 2024

Der Vorstand

Dr. Ulrike Santjer    Mehmet Karaca
""", {"title": "Richtlinie zum Umgang mit Geschenken und Einladungen", "authors": ["Ulrike Santjer", "Mehmet Karaca"], "date": "2024-11-27", "doc_type": "policy", "organization": "Norddeich Medizintechnik AG", "language": "de"}),

("g38", "odt", """# Incident Report: Cold Store Failure, Unit 4

| | |
|---|---|
| Site | Fennimore Seafood Co., Pier Road plant |
| Date of report | 21 July 2025 |
| Date of incident | 19 July 2025 |
| Reported by | Tevita Fonoti, shift engineer |

## What happened

At 02:40 the alarm for Unit 4 sounded. The temperature had risen from -20 °C to -11 °C. The night guard, Lucjan Mazur, called the on-call engineer, who arrived at 03:15.

## Cause

The fan motor on the evaporator had seized. The bearing was dry, and the last service record is fourteen months old.

## Action taken

- Stock was moved to Unit 2 by 04:30.
- 180 kg of prawns had started to thaw and were destroyed.
- A new motor was fitted the same afternoon.

## Follow-up

Service all evaporator fans every six months. Add a second alarm at -16 °C.
""", {"title": "Incident Report: Cold Store Failure, Unit 4", "authors": ["Tevita Fonoti"], "date": "2025-07-21", "doc_type": "report", "organization": "Fennimore Seafood Co.", "language": "en"}),

("g39", "pdf", """COMUNICADO DE IMPRENSA

**Transportes Serra Azul põe em circulação os primeiros autocarros elétricos**

A Transportes Serra Azul apresenta na próxima segunda-feira os seus primeiros seis autocarros elétricos, que vão servir as linhas 3 e 8. Com esta mudança, a empresa prevê poupar 190 mil litros de gasóleo por ano.

Cada veículo transporta 74 passageiros e tem autonomia para 280 quilómetros. O carregamento é feito durante a noite, no parque de recolha.

"É um investimento que os passageiros vão notar logo no primeiro dia, pelo silêncio", afirma o administrador Quintino Falcato.

Os preços dos bilhetes mantêm-se.

Vila Fernal, 13 de junho de 2025

Informações para a comunicação social: Dina Matsinhe, Gabinete de Comunicação
""", {"title": "Transportes Serra Azul põe em circulação os primeiros autocarros elétricos", "authors": ["Dina Matsinhe"], "date": "2025-06-13", "doc_type": "press_release", "organization": "Transportes Serra Azul", "language": "pt"}),

("g40", "html", """# Do Paper Reminders Still Work? Evidence from a Small-Town Library

**Author:** Constance Bellweather

**Affiliation:** Department of Information Studies, Ashcombe University

**Date:** December 9, 2024

## Abstract

Many libraries have dropped paper overdue notices. This paper reports a six-month trial in which 812 borrowers were assigned at random to paper, e-mail or both. Borrowers over 60 returned books sooner after a paper notice. For everyone else the channel made no difference.

## Background

Reminder studies tend to come from large cities. Rahimi (2020) found that text messages worked best, but only among students.

## Results

| Group | Median days to return |
|---|---|
| Paper | 6 |
| E-mail | 8 |
| Both | 6 |

## Limitations

The trial covered one library and one winter. Postal delays may have affected the paper group.

## Conclusion

Libraries can save money by sending paper notices only to those who ask for them.
""", {"title": "Do Paper Reminders Still Work? Evidence from a Small-Town Library", "authors": ["Constance Bellweather"], "date": "2024-12-09", "doc_type": "paper", "organization": "Ashcombe University", "language": "en"}),

("g41", "docx", """Seguros Mutua Cantueso

Departamento de Siniestros

Valdeoro, 18 de marzo de 2025

D. Leandro Cifuentes Maza

**Asunto:** Resolución de su expediente por daños de agua

Estimado señor Cifuentes:

Hemos terminado de revisar el parte que nos envió el 24 de febrero. Tras la visita del perito, don Ramiro Tejada, aceptamos la reparación del techo del baño y de la pared contigua.

La indemnización asciende a 1.145 euros, una vez descontada la franquicia de 150 euros. Recibirá el ingreso en su cuenta en un plazo de diez días hábiles.

Los daños en el mueble del pasillo no están cubiertos por su póliza. Si no está de acuerdo, puede presentar una reclamación por escrito en el plazo de dos meses.

Atentamente,

Montserrat Aldecoa

Gestora de siniestros
""", {"title": "Resolución de su expediente por daños de agua", "authors": ["Montserrat Aldecoa"], "date": "2025-03-18", "doc_type": "letter", "organization": "Seguros Mutua Cantueso", "language": "es"}),

("g42", "odt", """**Condominio Le Ginestre**

# Verbale di assemblea ordinaria

Il giorno 28 gennaio 2026, alle ore 18.30, presso la sala parrocchiale, si è riunita in seconda convocazione l'assemblea dei condomini.

Assume la presidenza la signora Loredana Pautasso; funge da segretario il signor Kwame Boateng. Il presidente constata la presenza di 14 condomini su 22, pari a 631 millesimi, e dichiara valida la seduta.

**Punto 1 – Rendiconto 2025.** L'amministratore, rag. Silvano Tedeschi, illustra le spese. Il rendiconto è approvato all'unanimità.

**Punto 2 – Tinteggiatura delle scale.** Dopo ampia discussione si sceglie il preventivo più basso, pari a € 7.300. Contrari due condomini.

**Punto 3 – Varie.** Si ricorda di non lasciare biciclette nell'androne.

La seduta è tolta alle ore 20.15.

Letto, confermato e sottoscritto

Il presidente: Loredana Pautasso

Il segretario: Kwame Boateng
""", {"title": "Verbale di assemblea ordinaria", "authors": ["Loredana Pautasso", "Kwame Boateng"], "date": "2026-01-28", "doc_type": "minutes", "organization": "Condominio Le Ginestre", "language": "it"}),

("g43", "pdf", """# Handleiding kassasysteem voor winkelmedewerkers

Kringloopwinkel Tweede Ronde

Versie 1.4, 11 maart 2025

Samengesteld door Fenna Dijkhuis en Ruben Tjon-A-Fat

## 1. Kassa openen

1. Log in met je persoonlijke code van vier cijfers.
2. Tel het wisselgeld. Er hoort € 150 in de lade te zitten.
3. Druk op START DAG.

## 2. Verkoop

Kies de productgroep en typ het bedrag van het prijskaartje in. Kleding heeft een groene toets, meubels een blauwe. Vraag altijd of de klant een bon wil.

## 3. Fout gemaakt?

Druk op CORRECTIE zolang de verkoop nog open staat. Is de bon al geprint, roep dan de dagcoördinator. Alleen die kan een bon annuleren.

## 4. Kassa sluiten

- Tel de lade samen met een collega.
- Print het dagoverzicht en stop het bij het geld.
- Leg de envelop in de kluis.
""", {"title": "Handleiding kassasysteem voor winkelmedewerkers", "authors": ["Fenna Dijkhuis", "Ruben Tjon-A-Fat"], "date": "2025-03-11", "doc_type": "manual", "organization": "Kringloopwinkel Tweede Ronde", "language": "nl"}),

("g44", "html", """# The Harbour Lantern

*Monthly newsletter of the Skerrow Island Heritage Society*

Issue 62 | 1 August 2025 | Editor: Morwenna Pascoe

## Lighthouse open day

More than 300 people climbed the tower on 12 July. Thank you to everyone who baked, parked cars and answered the same question about the lamp forty times.

## From the archive

Bertil Haugen has given us his grandfather's fishing logs from 1931 to 1946. They will be scanned over the winter. If you can read old Norwegian handwriting, we would like to hear from you.

## Dates for your diary

- 16 August: guided walk to the kelp kilns
- 30 August: talk by Dr Anjali Deshmukh on island place names
- 13 September: beach clean, meet at the slipway

## Membership

Fees stay at £12 for the year. Cash is fine.
""", {"title": "The Harbour Lantern", "authors": ["Morwenna Pascoe"], "date": "2025-08-01", "doc_type": "other", "organization": "Skerrow Island Heritage Society", "language": "en"}),

("g45", "docx", """# Promemoria interno

**A:** responsabili di reparto

**Da:** Gianmarco Uberti, Ufficio Acquisti

**Oggetto:** Ordini di materiale prima della chiusura estiva

**Data:** 2 luglio 2025

Il magazzino resterà chiuso dall'11 al 24 agosto. Per evitare ritardi, gli ordini di materiale vanno inviati entro venerdì 18 luglio.

Vi chiedo di controllare in particolare:

- guanti e occhiali di protezione
- cartoni per imballaggio
- olio per le presse

Gli ordini urgenti dopo il 18 luglio saranno accettati solo con la firma del direttore di stabilimento, Pierluigi Sanna.

Grazie a tutti per la collaborazione.

Ceramiche Montefalco S.p.A.
""", {"title": "Ordini di materiale prima della chiusura estiva", "authors": ["Gianmarco Uberti"], "date": "2025-07-02", "doc_type": "memo", "organization": "Ceramiche Montefalco S.p.A.", "language": "it"}),

("g46", "odt", """# Fatura FT 2025/482

**Lavandaria Industrial Espuma Branca, Lda.**

Data de emissão: 31-10-2025

Data de vencimento: 30-11-2025

Cliente: Hotel Miradouro da Foz

| Descrição | Quantidade | Preço unitário | Valor |
|---|---|---|---|
| Lençóis | 420 | 0,75 € | 315,00 € |
| Toalhas de banho | 610 | 0,45 € | 274,50 € |
| Toalhas de mesa | 85 | 1,10 € | 93,50 € |

Total sem IVA: 683,00 €

IVA (23%): 157,09 €

**Total a pagar: 840,09 €**

Os serviços foram prestados durante o mês de outubro de 2025. Pagamento por transferência bancária.

Obrigado pela sua preferência.
""", {"title": "Fatura FT 2025/482", "authors": [], "date": "2025-10-31", "doc_type": "invoice", "organization": "Lavandaria Industrial Espuma Branca, Lda.", "language": "pt"}),

("g47", "pdf", """BLUE HERON CREDIT UNION

# Social Media Policy

Effective January 5, 2026

**1. Who this applies to.** All employees, interns and board members, on both work and personal accounts.

**2. Speaking for the credit union.** Only the communications team may post in our name. If a reporter contacts you, pass the request on and do not reply yourself.

**3. Member privacy.** Never mention a member, an account or a transaction, even without a name. Do not post photos taken behind the counter.

**4. Personal accounts.** You are free to say where you work. Make clear that your opinions are your own.

**5. Mistakes.** If you post something you should not have, delete it and tell your manager the same day. Honest mistakes are treated as such.

**6. Questions.** Ask your manager or the human resources office.

Issued by Theodora Vanterpool, Vice President, Human Resources
""", {"title": "Social Media Policy", "authors": ["Theodora Vanterpool"], "date": "2026-01-05", "doc_type": "policy", "organization": "BLUE HERON CREDIT UNION", "language": "en"}),

("g48", "html", """# Lastenräder im Handwerk: Erfahrungen aus zwölf Betrieben

Annika Weidenhöfer, Tarek Al-Masri, Benedikt Stoiber

Hochschule für Mobilität Rheinfelde

Eingereicht am 14. August 2025

## Zusammenfassung

Handwerksbetriebe nutzen in der Stadt meist Transporter, obwohl viele Fahrten kurz sind. Wir haben zwölf Betriebe begleitet, die ein halbes Jahr lang ein elektrisches Lastenrad getestet haben. Im Mittel wurden 38 Prozent der Fahrten verlagert. Acht Betriebe behielten das Rad nach dem Test.

**Schlagwörter:** Lastenrad, Handwerk, Stadtverkehr

## 1 Einleitung

Bisherige Untersuchungen betrachten vor allem Lieferdienste (vgl. Moosbrugger 2021). Zum Handwerk liegen kaum Daten vor.

## 2 Vorgehen

Alle Fahrten wurden in einem Fahrtenbuch erfasst. Ergänzend führten wir 24 Interviews mit Beschäftigten.

## 3 Ergebnisse

Entscheidend waren die Parkplatzsuche und das Gewicht der Werkzeuge. Maler und Elektriker stiegen häufiger um als Installateure.

## 4 Fazit

Ein Lastenrad ersetzt den Transporter selten ganz, macht aber oft das zweite Fahrzeug überflüssig.
""", {"title": "Lastenräder im Handwerk: Erfahrungen aus zwölf Betrieben", "authors": ["Annika Weidenhöfer", "Tarek Al-Masri", "Benedikt Stoiber"], "date": "2025-08-14", "doc_type": "paper", "organization": "Hochschule für Mobilität Rheinfelde", "language": "de"}),
]
