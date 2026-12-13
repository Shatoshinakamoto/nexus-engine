"""NTI-105 held-out fixture set: 30 hand-written documents (self-written, fictional people and organisations).

Each entry: (name, source format to render through the real converter, Markdown source, truth). The gate script
renders the Markdown to that format (pandoc / LibreOffice) and converts it back with nexus-docconv, so the model
sees real converter output. Truth fields: title, authors (list), date (ISO or None), doc_type, organization,
language. Written 2026-12-13 for the NTI-105 gate after the NTI-60 study; not used to tune anything.
"""

DOCS = [
("a01", "docx", """# Minutes — Riverside Tenants' Association

Date: 4 March 2025
Location: Community hall, Riverside Court

Present: Joan Avery (chair), Felix Huang, Mara Quint

1. The boiler repair promised for 15 January 2025 is still open.
2. Felix Huang will write to Kingsbridge Housing.

Minutes recorded by Mara Quint.
""", {"title":"Minutes — Riverside Tenants' Association","authors":["Mara Quint"],"date":"2025-03-04","doc_type":"minutes","organization":"Riverside Tenants' Association","language":"en"}),
("a02", "odt", """# Invoice 7781

**Brightwater Plumbing Ltd**

Invoice date: 19/11/2024 (day/month/year)

| Item | Amount |
|---|---|
| Replace valve | 85.00 |
| Call-out | 40.00 |

Bill to: Oakfield Primary School
""", {"title":"Invoice 7781","authors":[],"date":"2024-11-19","doc_type":"invoice","organization":"Brightwater Plumbing Ltd","language":"en"}),
("a03", "pdf", """# Effects of Mulch Depth on Soil Moisture in Urban Allotments

Rosa Lindqvist and Tariq Mansour

Department of Plant Sciences, Northgate University

## Abstract

Across 24 plots we found that 8 cm of mulch kept soil moisture 19% higher than bare soil during July.

## 1 Introduction

Earlier work (Petrov, 2019) studied rural fields only.
""", {"title":"Effects of Mulch Depth on Soil Moisture in Urban Allotments","authors":["Rosa Lindqvist","Tariq Mansour"],"date":None,"doc_type":"paper","organization":"Northgate University","language":"en"}),
("a04", "docx", """**Harlow & Finch Solicitors**
12 Market Row, Easton

28 August 2025

Ms Ellen Baptiste
4 Orchard Lane

Dear Ms Baptiste,

**Re: Purchase of 4 Orchard Lane**

We confirm that contracts were exchanged on 26 August 2025. Completion is set for 30 September 2025.

Yours sincerely,

Owen Pritchard
Partner
""", {"title":"Re: Purchase of 4 Orchard Lane","authors":["Owen Pritchard"],"date":"2025-08-28","doc_type":"letter","organization":"Harlow & Finch Solicitors","language":"en"}),
("a05", "html", """# Password and Account Policy

Issued by: Stonebridge Credit Union, Information Security Office
Effective: 1 July 2025

## Scope

Applies to all staff and contractors.

## Rules

- Passwords must be at least 15 characters.
- Multi-factor authentication is required for remote access.
""", {"title":"Password and Account Policy","authors":[],"date":"2025-07-01","doc_type":"policy","organization":"Stonebridge Credit Union","language":"en"}),
("a06", "pdf", """# Kompostieranlage Westfeld — Jahresbericht 2024

Erstellt von Lena Hartmann und Jörg Bauer

Stadt Westfeld, Umweltamt

Stand: 15.02.2025

## Zusammenfassung

Die Anlage verarbeitete 2024 rund 3.200 Tonnen Grünschnitt, 8 % mehr als im Vorjahr.
""", {"title":"Kompostieranlage Westfeld — Jahresbericht 2024","authors":["Lena Hartmann","Jörg Bauer"],"date":"2025-02-15","doc_type":"report","organization":"Stadt Westfeld","language":"de"}),
("a07", "docx", """# Note de service

**De :** Camille Laurent, direction des ressources humaines
**À :** tout le personnel
**Date :** 3 février 2025
**Objet :** Fermeture des bureaux

Les bureaux de Lumière Conseil seront fermés le 14 février 2025 pour inventaire.
""", {"title":"Note de service","authors":["Camille Laurent"],"date":"2025-02-03","doc_type":"memo","organization":"Lumière Conseil","language":"fr"}),
("a08", "odt", """# Manual de usuario: Báscula BX-200

Versión 2.1

## Instalación

1. Coloque la báscula sobre una superficie plana.
2. Conecte el adaptador de corriente.

## Calibración

Use una pesa de 5 kg.
""", {"title":"Manual de usuario: Báscula BX-200","authors":[],"date":None,"doc_type":"manual","organization":None,"language":"es"}),
("a09", "html", """FOR IMMEDIATE RELEASE

# Pinecrest Library Opens Late-Night Study Rooms

PINECREST, 9 January 2026 — Pinecrest Public Library will keep four study rooms open until midnight from 2 February 2026.

"Students asked for this," said library director Abel Mensah.

Press contact: Rhea Collins
""", {"title":"Pinecrest Library Opens Late-Night Study Rooms","authors":["Rhea Collins"],"date":"2026-01-09","doc_type":"press_release","organization":"Pinecrest Public Library","language":"en"}),
("a10", "docx", """# Quarterly Sales Review — Q3 2025

Prepared by Nadia Petrova, Sales Operations
Tallow Candle Company
October 2025

## Highlights

- Revenue up 6% on Q2.
- The Lisbon store opened on 12 August 2025.
""", {"title":"Quarterly Sales Review — Q3 2025","authors":["Nadia Petrova"],"date":None,"doc_type":"report","organization":"Tallow Candle Company","language":"en"}),
("a11", "pdf", """# Hoja de servicio técnico

Talleres Mecánicos Ruiz S.L.

Fecha: 7 de mayo de 2025
Técnico: Andrés Molina

| Trabajo | Horas |
|---|---|
| Cambio de aceite | 1 |
| Revisión de frenos | 2 |

Factura n.º 2025-341
""", {"title":"Hoja de servicio técnico","authors":["Andrés Molina"],"date":"2025-05-07","doc_type":"invoice","organization":"Talleres Mecánicos Ruiz S.L.","language":"es"}),
("a12", "docx", """# Board Meeting Agenda and Minutes

Greenway Cycling Club
Held on Thursday, 22 May 2025, online

Attendees: Ivy Thornton, Marcus Bell, Sunil Rao

## Decisions

- The summer ride moves to 6 July 2025.
- Membership fee stays at 30 euros.

Secretary: Marcus Bell
""", {"title":"Board Meeting Agenda and Minutes","authors":["Marcus Bell"],"date":"2025-05-22","doc_type":"minutes","organization":"Greenway Cycling Club","language":"en"}),
("a13", "html", """# How to Reset the Router

This guide explains how to restore factory settings on the NetBox 5 router.

1. Hold the reset button for 10 seconds.
2. Wait until the light turns green.
3. Log in at the address on the label.
""", {"title":"How to Reset the Router","authors":[],"date":None,"doc_type":"manual","organization":None,"language":"en"}),
("a14", "odt", """Ilse Vermeer
Kanaalstraat 9
Utrecht

12 June 2025

To the Admissions Office
Westbrook College

Dear Admissions Team,

I would like to apply for the evening course in bookkeeping starting 1 September 2025.

Kind regards,
Ilse Vermeer
""", {"title":None,"authors":["Ilse Vermeer"],"date":"2025-06-12","doc_type":"letter","organization":None,"language":"en"}),
("a15", "pdf", """# Data Retention Standard

| Field | Value |
|---|---|
| Owner | Compliance Team |
| Organisation | Meridian Freight Group |
| Approved | 2025-03-31 |
| Next review | 2026-03-31 |

## Purpose

Defines how long shipping records are kept.
""", {"title":"Data Retention Standard","authors":[],"date":"2025-03-31","doc_type":"policy","organization":"Meridian Freight Group","language":"en"}),
("a16", "docx", """# Une méthode simple pour estimer la consommation d'eau des bâtiments scolaires

Hugo Lefèvre, Amina Diallo

Institut technique de Rennes

## Résumé

Nous proposons une méthode fondée sur les relevés mensuels de 40 écoles.
""", {"title":"Une méthode simple pour estimer la consommation d'eau des bâtiments scolaires","authors":["Hugo Lefèvre","Amina Diallo"],"date":None,"doc_type":"paper","organization":"Institut technique de Rennes","language":"fr"}),
("a17", "html", """# Weekly Update

From: Greta Olsen
Team: Platform Engineering, Tidewell Software
Week ending 7 November 2025

## Done

- Migrated the build servers.

## Next

- Review the backup plan with Omar Haddad on 12 November 2025.
""", {"title":"Weekly Update","authors":["Greta Olsen"],"date":"2025-11-07","doc_type":"memo","organization":"Tidewell Software","language":"en"}),
("a18", "docx", """# Pressemitteilung

## Bäckerei Sonnenkorn eröffnet zweite Filiale

Freiburg, 3. März 2025 — Die Bäckerei Sonnenkorn eröffnet am 15. März eine Filiale in der Altstadt.

„Wir freuen uns auf die neuen Kunden“, sagt Inhaberin Petra Wolf.

Pressekontakt: Tim Krause
""", {"title":"Bäckerei Sonnenkorn eröffnet zweite Filiale","authors":["Tim Krause"],"date":"2025-03-03","doc_type":"press_release","organization":"Bäckerei Sonnenkorn","language":"de"}),
("a19", "odt", """# Grant Report: Community Orchard Project

Submitted to: Fenwick Foundation
Submitted by: Hollow Oak Community Trust
Report date: 30 September 2025
Author: Dev Chatterjee

## Outcomes

We planted 60 fruit trees and ran 12 workshops.
""", {"title":"Grant Report: Community Orchard Project","authors":["Dev Chatterjee"],"date":"2025-09-30","doc_type":"report","organization":"Hollow Oak Community Trust","language":"en"}),
("a20", "pdf", """# Receipt

Corner Books
Sale no. 55102
2 December 2025

| Title | Price |
|---|---|
| The River Atlas | 18.00 |
| Garden Birds | 9.50 |

Total paid: 27.50
""", {"title":"Receipt","authors":[],"date":"2025-12-02","doc_type":"invoice","organization":"Corner Books","language":"en"}),
("a21", "docx", """# Verbale della riunione del comitato

Data: 11 aprile 2025

Presenti: Giulia Romano, Paolo Ricci

Si approva il bilancio.

Verbalizzante: Paolo Ricci
""", {"title":"Verbale della riunione del comitato","authors":["Paolo Ricci"],"date":"2025-04-11","doc_type":"minutes","organization":None,"language":"it"}),
("a22", "html", """# Release Notes — Ledgerly 4.2

Published 18 June 2025 by the Ledgerly team at Quillstone Labs

## New

- CSV import of bank statements.

## Fixed

- Totals were wrong when a month had 31 days.
""", {"title":"Release Notes — Ledgerly 4.2","authors":[],"date":"2025-06-18","doc_type":"other","organization":"Quillstone Labs","language":"en"}),
("a23", "docx", """# Field Trip Consent Form

Ashgrove Secondary School

Trip: Natural History Museum
Date of trip: 20 March 2026

I give permission for my child to attend.

Parent signature: ____________
""", {"title":"Field Trip Consent Form","authors":[],"date":None,"doc_type":"other","organization":"Ashgrove Secondary School","language":"en"}),
("a24", "pdf", """# Inspection Report — Unit 14, Dockside Estate

Inspector: Callum Reid
Inspection date: 9 October 2025
Client: Saltmarsh Property Management

## Findings

- Damp in the north bedroom.
- Smoke alarm working.

Previous inspection: 11 April 2025.
""", {"title":"Inspection Report — Unit 14, Dockside Estate","authors":["Callum Reid"],"date":"2025-10-09","doc_type":"report","organization":"Saltmarsh Property Management","language":"en"}),
("a25", "odt", """# Política de privacidad

Clínica Dental Sonrisa

Última actualización: 2 de enero de 2026

## Datos que recogemos

Nombre, teléfono e historial clínico.
""", {"title":"Política de privacidad","authors":[],"date":"2026-01-02","doc_type":"policy","organization":"Clínica Dental Sonrisa","language":"es"}),
("a26", "html", """# Memo: Parking During Roadworks

To: All staff
From: Facilities, Larkspur Hospital
Author: Bernadette Kaur
Date: 14/02/2025

The east car park closes from 17/02/2025 for four weeks.
""", {"title":"Memo: Parking During Roadworks","authors":["Bernadette Kaur"],"date":"2025-02-14","doc_type":"memo","organization":"Larkspur Hospital","language":"en"}),
("a27", "docx", """# Benutzerhandbuch Wetterstation WS-3

Ausgabe 1.0

## Sicherheitshinweise

Nicht im Regen öffnen.

## Inbetriebnahme

Batterien einlegen und die Taste SET drücken.
""", {"title":"Benutzerhandbuch Wetterstation WS-3","authors":[],"date":None,"doc_type":"manual","organization":None,"language":"de"}),
("a28", "pdf", """# Rapport annuel 2024

Association Les Jardins Partagés

Rédigé par Sophie Marchand, présidente

Lyon, le 28 février 2025

## Activités

Nous avons accueilli 140 adhérents.
""", {"title":"Rapport annuel 2024","authors":["Sophie Marchand"],"date":"2025-02-28","doc_type":"report","organization":"Association Les Jardins Partagés","language":"fr"}),
("a29", "docx", """# Meeting Notes: API Versioning

Attendees: Kofi Boateng, Lin Wei, Sara Novak
Notes by: Lin Wei

## Decision

We keep v1 until 31 March 2026 and announce v2 on 15 January 2026.
""", {"title":"Meeting Notes: API Versioning","authors":["Lin Wei"],"date":None,"doc_type":"minutes","organization":None,"language":"en"}),
("a30", "html", """# Volunteer Handbook

Seabright Animal Rescue

Written by Hattie Morgan
Last revised 5 May 2025

## Your first day

Sign in at the front desk and collect your badge.
""", {"title":"Volunteer Handbook","authors":["Hattie Morgan"],"date":"2025-05-05","doc_type":"manual","organization":"Seabright Animal Rescue","language":"en"}),
]
