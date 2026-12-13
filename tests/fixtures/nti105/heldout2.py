"""NTI-105 held-out set 2: 40 hand-written documents (fictional people and organisations), the FINAL gate set.

Written 2026-12-13 02:10Z, after set 1 (docs.py) had been scored and its misses inspected (set 1 is therefore a
development set). This file is committed before any prompt change is tried, and the gate is run on it once per
candidate; it is never used to choose wording. Same entry shape and truth conventions as docs.py:
  title         the heading or subject line as written (prefixes such as "Re:" kept), None if there is none
  authors       the people who wrote or signed it (not recipients, attendees or people only mentioned)
  date          the document's own date (ISO), None if it has none
  doc_type      memo, letter, report, invoice, minutes, paper, press_release, policy, manual, other
  organization  the issuing organisation, name only (no department), None if none
  language      ISO 639-1
"""

DOCS = [
("b01", "docx", """**Fenwick Garden Centre**
3 Mill Lane, Ashby

17 June 2025

Dear Mr Okoro,

# Re: Your order of climbing roses

The roses you ordered arrive on 24 June. We will phone you the day before delivery.

Kind regards,

Hannah Pryce
Customer Service
""", {"title":"Re: Your order of climbing roses","authors":["Hannah Pryce"],"date":"2025-06-17","doc_type":"letter","organization":"Fenwick Garden Centre","language":"en"}),
("b02", "pdf", """# Water Use in Three Office Buildings, 2024

Prepared by: Omar Sadiq, Facilities Analyst
Coldstream Estates

Date: 9 January 2025

## Summary

Building B used 31% less water after the tap aerators were fitted in May.
""", {"title":"Water Use in Three Office Buildings, 2024","authors":["Omar Sadiq"],"date":"2025-01-09","doc_type":"report","organization":"Coldstream Estates","language":"en"}),
("b03", "odt", """# Rechnung Nr. 2025-114

Malerbetrieb Kowalski GmbH
Lindenstraße 8, 04109 Leipzig

Rechnungsdatum: 21.05.2025

| Leistung | Betrag |
|---|---|
| Wohnzimmer streichen | 640,00 EUR |

Bitte zahlen Sie innerhalb von 14 Tagen.
""", {"title":"Rechnung Nr. 2025-114","authors":[],"date":"2025-05-21","doc_type":"invoice","organization":"Malerbetrieb Kowalski GmbH","language":"de"}),
("b04", "html", """# Minutes of the Board Meeting

**Northfield Rowing Club**

Held on 2 February 2026 at the boathouse.

Present: Carla Mendes (chair), Ben Ashworth, Priya Nair, Tom Ellery

1. New boat insurance approved.
2. Spring regatta set for 18 April 2026.

Minutes taken by Priya Nair, Secretary.
""", {"title":"Minutes of the Board Meeting","authors":["Priya Nair"],"date":"2026-02-02","doc_type":"minutes","organization":"Northfield Rowing Club","language":"en"}),
("b05", "docx", """# MEMORANDUM

**To:** All laboratory staff
**From:** Dr. Irene Vasquez, Head of Lab Safety
**Date:** 3 November 2025
**Subject:** Fume hood checks

Fume hoods in rooms 2.10 to 2.14 will be tested on 10 November. Please clear them by 9 am.

Halvern Institute of Chemistry
""", {"title":"Fume hood checks","authors":["Irene Vasquez"],"date":"2025-11-03","doc_type":"memo","organization":"Halvern Institute of Chemistry","language":"en"}),
("b06", "pdf", """# Communiqué de presse

## La Fromagerie Belmont reçoit le prix régional de la qualité

Annecy, le 14 mars 2025 — La Fromagerie Belmont a reçu hier le prix régional de la qualité pour son reblochon fermier.

Contact presse : Claire Dumas, claire.dumas@example.org
""", {"title":"La Fromagerie Belmont reçoit le prix régional de la qualité","authors":["Claire Dumas"],"date":"2025-03-14","doc_type":"press_release","organization":"La Fromagerie Belmont","language":"fr"}),
("b07", "docx", """# Remote Work Policy

**Brackenridge Logistics Ltd**
Version 2.1, effective 1 September 2025

Owner: Human Resources

## 1. Scope

This policy applies to all office-based employees.

## 2. Equipment

The company provides a laptop and a headset.
""", {"title":"Remote Work Policy","authors":[],"date":"2025-09-01","doc_type":"policy","organization":"Brackenridge Logistics Ltd","language":"en"}),
("b08", "odt", """# Manual de usuario — Cafetera Brio 200

Electrodomésticos Sierra S.L.

## Antes del primer uso

Lave el depósito con agua tibia.

## Limpieza

Descalcifique la cafetera cada tres meses.
""", {"title":"Manual de usuario — Cafetera Brio 200","authors":[],"date":None,"doc_type":"manual","organization":"Electrodomésticos Sierra S.L.","language":"es"}),
("b09", "html", """# Bird Counts on Restored Wet Meadows

Yusuf Demir¹, Agnes Holm² and Kenji Watanabe¹

¹ Department of Ecology, Eastmoor University
² Fenland Wildlife Trust

## Abstract

Breeding wader counts doubled within three years of rewetting.
""", {"title":"Bird Counts on Restored Wet Meadows","authors":["Yusuf Demir","Agnes Holm","Kenji Watanabe"],"date":None,"doc_type":"paper","organization":"Eastmoor University","language":"en"}),
("b10", "docx", """Studio Verde Architetti
Via Garibaldi 21, Torino

Torino, 8 luglio 2025

Gentile Sig.ra Ferri,

# Oggetto: Preventivo per la ristrutturazione del bagno

le inviamo in allegato il preventivo richiesto.

Cordiali saluti,

Arch. Luca Bianchi
""", {"title":"Oggetto: Preventivo per la ristrutturazione del bagno","authors":["Luca Bianchi"],"date":"2025-07-08","doc_type":"letter","organization":"Studio Verde Architetti","language":"it"}),
("b11", "pdf", """# Invoice

**Invoice no.** INV-3307
**Date:** 30/09/2025

From: Copperline Web Design
To: Hilltop Dental Practice

| Description | Amount |
|---|---|
| Website maintenance, September | 150.00 |

Payment due within 30 days.
""", {"title":"Invoice","authors":[],"date":"2025-09-30","doc_type":"invoice","organization":"Copperline Web Design","language":"en"}),
("b12", "docx", """# Notulen ledenvergadering

**Volkstuinvereniging De Bonte Akker**

Datum: 12 april 2025

Aanwezig: Sanne de Vries (voorzitter), Joost Bakker, Fatima El Amrani

1. De contributie blijft gelijk.
2. Nieuwe waterkraan bij tuin 14.

Notulist: Joost Bakker
""", {"title":"Notulen ledenvergadering","authors":["Joost Bakker"],"date":"2025-04-12","doc_type":"minutes","organization":"Volkstuinvereniging De Bonte Akker","language":"nl"}),
("b13", "html", """# Spring Fair — Saturday 10 May

Come to the **Elmstead Primary School PTA** spring fair: cakes, a tombola and face painting from 11 am.

All money raised goes to the new library corner.
""", {"title":"Spring Fair — Saturday 10 May","authors":[],"date":None,"doc_type":"other","organization":"Elmstead Primary School PTA","language":"en"}),
("b14", "odt", """# Annual Report 2024

**Seaview Hospice Charity**

Message from the chair, Graham Liddell

In 2024 our nurses cared for 412 patients at home and in the hospice.

## Finances

Income rose by 8%.

Approved by the trustees on 20 March 2025.
""", {"title":"Annual Report 2024","authors":["Graham Liddell"],"date":"2025-03-20","doc_type":"report","organization":"Seaview Hospice Charity","language":"en"}),
("b15", "pdf", """# Datenschutzrichtlinie

Bergblick Software AG

Stand: 01.03.2026

## 1. Zweck

Diese Richtlinie beschreibt, wie wir personenbezogene Daten verarbeiten.

## 2. Speicherdauer

Logdateien werden nach 30 Tagen gelöscht.
""", {"title":"Datenschutzrichtlinie","authors":[],"date":"2026-03-01","doc_type":"policy","organization":"Bergblick Software AG","language":"de"}),
("b16", "docx", """# Memo

To: Night shift supervisors
From: Leon Fraser, Operations Manager
Date: 05/12/2025 (day/month/year)
Re: Loading dock lights

The new LED lights on dock 3 are fitted on Monday. Use dock 4 until noon.

Ironbridge Distribution
""", {"title":"Re: Loading dock lights","authors":["Leon Fraser"],"date":"2025-12-05","doc_type":"memo","organization":"Ironbridge Distribution","language":"en"}),
("b17", "html", """# Quick Start Guide: SoundPod Mini

**Larkhill Audio**

1. Charge the speaker for 2 hours.
2. Hold the power button for 3 seconds.
3. Pair it with your phone under Bluetooth settings.
""", {"title":"Quick Start Guide: SoundPod Mini","authors":[],"date":None,"doc_type":"manual","organization":"Larkhill Audio","language":"en"}),
("b18", "odt", """# Nota de imprensa

## Cooperativa Vale Verde abre mercado de produtores em Braga

Braga, 22 de outubro de 2025 — A Cooperativa Vale Verde abre no sábado um mercado semanal de produtores locais.

Contacto: Rui Fonseca
""", {"title":"Cooperativa Vale Verde abre mercado de produtores em Braga","authors":["Rui Fonseca"],"date":"2025-10-22","doc_type":"press_release","organization":"Cooperativa Vale Verde","language":"pt"}),
("b19", "docx", """Dear neighbours,

# Street party on Elm Close

We are planning a street party on Sunday 7 September 2025. The council has agreed to close the road from 12 to 6 pm.

Please let us know by 20 August if you can bring a table.

Best wishes,
Ruth and Daniel Osei, number 14
""", {"title":"Street party on Elm Close","authors":["Ruth Osei","Daniel Osei"],"date":None,"doc_type":"letter","organization":None,"language":"en"}),
("b20", "pdf", """# Low-Power Wake Word Detection on Microcontrollers

Ana Ribeiro, Department of Electrical Engineering, Portwell Technical University
Mateus Costa, Portwell Technical University

## Abstract

A 40 kB model reached 94% recall at one false wake per hour.
""", {"title":"Low-Power Wake Word Detection on Microcontrollers","authors":["Ana Ribeiro","Mateus Costa"],"date":None,"doc_type":"paper","organization":"Portwell Technical University","language":"en"}),
("b21", "html", """# Receipt

**The Copper Kettle Café**

12/03/2026 14:22

| Item | Price |
|---|---|
| Flat white | 3.20 |
| Scone | 2.80 |

Total 6.00 — Thank you!
""", {"title":"Receipt","authors":[],"date":"2026-03-12","doc_type":"invoice","organization":"The Copper Kettle Café","language":"en"}),
("b22", "docx", """# Verslag proefproject deelfietsen

Gemeente Zandhoven, afdeling Mobiliteit

Opgesteld door: Pieter Claes
Datum: 30 juni 2025

## Resultaten

In zes maanden werden 18.400 ritten gemaakt.
""", {"title":"Verslag proefproject deelfietsen","authors":["Pieter Claes"],"date":"2025-06-30","doc_type":"report","organization":"Gemeente Zandhoven","language":"nl"}),
("b23", "odt", """# Visitor Policy

**Oakhaven Care Home**

Last reviewed: 15 January 2026

Visiting hours are 10 am to 8 pm. Visitors must sign in at reception and wash their hands.

Children under 12 must be with an adult.
""", {"title":"Visitor Policy","authors":[],"date":"2026-01-15","doc_type":"policy","organization":"Oakhaven Care Home","language":"en"}),
("b24", "pdf", """# Procès-verbal de l'assemblée générale

Association Les Amis du Vieux Moulin

Le 9 novembre 2025, à 18 h, salle des fêtes de Saint-Aubin.

Présents : Marc Lefèvre (président), Sophie Garnier, Hugo Petit

1. Rapport financier adopté.
2. Travaux de toiture votés.

La secrétaire, Sophie Garnier
""", {"title":"Procès-verbal de l'assemblée générale","authors":["Sophie Garnier"],"date":"2025-11-09","doc_type":"minutes","organization":"Association Les Amis du Vieux Moulin","language":"fr"}),
("b25", "docx", """# IT Notice: Password Manager Roll-out

From: Service Desk, Granite Bay Insurance
Date: 2 March 2026

All staff will get a password manager licence on 9 March. Training videos are on the intranet.

Questions: ask Mei Tanaka, IT Service Desk lead.
""", {"title":"IT Notice: Password Manager Roll-out","authors":[],"date":"2026-03-02","doc_type":"memo","organization":"Granite Bay Insurance","language":"en"}),
("b26", "html", """# Factura simplificada

Ferretería Hermanos Ruiz
C/ Mayor 5, Zaragoza

Fecha: 04/02/2026

| Artículo | Importe |
|---|---|
| Tornillos (caja) | 6,50 |
| Taladro | 49,90 |
""", {"title":"Factura simplificada","authors":[],"date":"2026-02-04","doc_type":"invoice","organization":"Ferretería Hermanos Ruiz","language":"es"}),
("b27", "docx", """**Whitlow & Grange Accountants**

14 October 2025

Ms Leah Moran
Flat 2, 9 Harbour Street

# Your 2024/25 tax return

Dear Ms Moran,

We have filed your return. You will receive a refund of £214.

Yours sincerely,

Peter Whitlow
Partner
""", {"title":"Your 2024/25 tax return","authors":["Peter Whitlow"],"date":"2025-10-14","doc_type":"letter","organization":"Whitlow & Grange Accountants","language":"en"}),
("b28", "odt", """# Bedienungsanleitung Akku-Rasenmäher RM 36

Gartenwerk Hessler

## Sicherheit

Ziehen Sie vor jeder Reinigung den Akku ab.

## Laden

Die Ladezeit beträgt 90 Minuten.
""", {"title":"Bedienungsanleitung Akku-Rasenmäher RM 36","authors":[],"date":None,"doc_type":"manual","organization":"Gartenwerk Hessler","language":"de"}),
("b29", "pdf", """# Press Release

## Tamsin Ward Named Chief Executive of Brightfield Housing

Leeds, 5 August 2025 — Brightfield Housing today named Tamsin Ward as its new chief executive from 1 October.

Media contact: Owen Hale
""", {"title":"Tamsin Ward Named Chief Executive of Brightfield Housing","authors":["Owen Hale"],"date":"2025-08-05","doc_type":"press_release","organization":"Brightfield Housing","language":"en"}),
("b30", "docx", """# Weekly Menu

Monday: lentil soup
Tuesday: fish pie
Wednesday: vegetable curry

Hollybank Staff Canteen
""", {"title":"Weekly Menu","authors":[],"date":None,"doc_type":"other","organization":"Hollybank Staff Canteen","language":"en"}),
("b31", "html", """# Incident Report: Network Outage on 11 February 2026

Author: Diego Alvarez, Network Engineering
Cobalt Telecom

## Timeline

At 06:12 a core switch failed; traffic moved to the backup at 06:19.

## Cause

A firmware bug in the switch's power supply monitor.
""", {"title":"Incident Report: Network Outage on 11 February 2026","authors":["Diego Alvarez"],"date":None,"doc_type":"report","organization":"Cobalt Telecom","language":"en"}),
("b32", "odt", """# Circolare n. 12

Istituto Comprensivo Monte Rosa

Data: 15/09/2025

Ai genitori degli alunni delle classi prime.

Le lezioni iniziano alle 8:10. L'ingresso è dal cancello di via Roma.

La Dirigente Scolastica, Prof.ssa Elena Marchetti
""", {"title":"Circolare n. 12","authors":["Elena Marchetti"],"date":"2025-09-15","doc_type":"memo","organization":"Istituto Comprensivo Monte Rosa","language":"it"}),
("b33", "pdf", """# Code of Conduct for Volunteers

**Riverbend Food Bank**

Adopted 4 April 2025

1. Treat every visitor with respect.
2. Keep visitors' details private.
3. Report any safety concern to the shift lead.
""", {"title":"Code of Conduct for Volunteers","authors":[],"date":"2025-04-04","doc_type":"policy","organization":"Riverbend Food Bank","language":"en"}),
("b34", "docx", """# Effect of Cover Crops on Spring Soil Nitrate

Lucía Herrera and Samuel Okafor

Westvale Agricultural College

November 2025

## Abstract

Rye cover reduced spring nitrate leaching by 37% compared with bare fallow.
""", {"title":"Effect of Cover Crops on Spring Soil Nitrate","authors":["Lucía Herrera","Samuel Okafor"],"date":None,"doc_type":"paper","organization":"Westvale Agricultural College","language":"en"}),
("b35", "html", """# Mietvertrag Garage

Vermieter: Hausverwaltung Stein & Partner
Mieter: Jonas Albrecht

Beginn: 01.01.2026
Miete: 85 EUR im Monat

Unterschrieben in Kassel, 18.12.2025
""", {"title":"Mietvertrag Garage","authors":[],"date":"2025-12-18","doc_type":"other","organization":"Hausverwaltung Stein & Partner","language":"de"}),
("b36", "docx", """# Minutes — Project Kestrel Steering Group

Date: 21 January 2026
Organisation: Amberlight Games

Attendees: Noor Haddad, Felix Brandt, Owen Price

- Beta date moved to 3 March 2026.
- Felix Brandt to update the risk log.

Recorded by Owen Price
""", {"title":"Minutes — Project Kestrel Steering Group","authors":["Owen Price"],"date":"2026-01-21","doc_type":"minutes","organization":"Amberlight Games","language":"en"}),
("b37", "odt", """# Guide d'installation du thermostat ThermoLink

Domotique Arnaud SARL

## Étape 1

Coupez le courant au disjoncteur.

## Étape 2

Fixez le socle au mur avec les deux vis fournies.
""", {"title":"Guide d'installation du thermostat ThermoLink","authors":[],"date":None,"doc_type":"manual","organization":"Domotique Arnaud SARL","language":"fr"}),
("b38", "pdf", """Hartfield Borough Council
Planning Department

Ref: PL/2025/0418
20 November 2025

# Notice of planning decision

Dear Applicant,

Permission is granted for the single-storey rear extension at 22 Birch Road.

Signed,
Imogen Clarke
Planning Officer
""", {"title":"Notice of planning decision","authors":["Imogen Clarke"],"date":"2025-11-20","doc_type":"letter","organization":"Hartfield Borough Council","language":"en"}),
("b39", "html", """# Q4 2025 Customer Support Report

Prepared by Selin Arslan
Bluefinch Payments

Published 8 January 2026

## Volume

Tickets fell 12% after the new help centre launched.
""", {"title":"Q4 2025 Customer Support Report","authors":["Selin Arslan"],"date":"2026-01-08","doc_type":"report","organization":"Bluefinch Payments","language":"en"}),
("b40", "docx", """# Lost Cat

Grey tabby, answers to "Pepper", last seen on Station Road on 3 June.

Please call the number below if you see her.
""", {"title":"Lost Cat","authors":[],"date":None,"doc_type":"other","organization":None,"language":"en"}),
]
