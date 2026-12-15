# Opdracht 03 — Ticketoogst

## Scenario

Domein: `lab.local`. Je zit in het SOC-team.

Er landde een threat-intel-bulletin in je inbox dat waarschuwt dat aanvallers in
jouw sector het gemunt hebben op **serviceaccounts** — de accounts die
databanken, webapps en geplande taken draaien — omdat hun wachtwoorden vaak oud,
zwak en zelden gewijzigd zijn. Je manager wil weten: is er bij ons recent iets
soortgelijks gebeurd?

Er was geen alarm. Je bent aan het jagen (hunting), niet aan het reageren op een
melding. Enkel de domeincontroller en het werkstation van de gebruiker sturen
hun logs door naar Splunk.

## Je opdracht

Bepaal of iemand Kerberos-servicetickets heeft geoogst op een manier die lijkt op
een poging om wachtwoorden van serviceaccounts te kraken. Schrijf je bevindingen
uit. Probeer deze vragen te beantwoorden:

1. Vroeg één enkele gebruiker een ongewoon **aantal of een ongewone
   verscheidenheid** aan servicetickets aan op korte tijd? Normale gebruikers
   hebben er een paar nodig; hoe zou "te veel" eruitzien?
2. Valt er iets op aan **hoe** de tickets werden aangevraagd — bijvoorbeeld het
   gebruikte versleutelingstype? Waarom zou een aanvaller daar belang aan
   hechten?
3. Welk account deed de aanvragen, en vanaf welke host?
4. Welke services / accounts werden geviseerd? Zaten daar van die waardevolle
   serviceaccounts tussen waarvoor het bulletin waarschuwde?
5. Deze techniek is bewust stil. Waarom is ze moeilijk te detecteren, en wat zou
   het bedrijf kunnen doen om deze accounts moeilijker te kraken te maken?

## Spelregels

- Geen event-ID's, geen kant-en-klare zoekopdrachten. Dat is net de bedoeling.
- Onderbouw elke bewering met bewijs uit de logs.
- Deze is subtiel — de activiteit is "legitiem" protocolgebruik. Focus op
  **volume**, **verscheidenheid** en de **keuze van versleuteling**.

## Hints (enkel als je vastzit)

<details markdown="1">
<summary>Duwtje 1</summary>

Dit verloopt allemaal over Kerberos, en de interessante actie is één account dat
aan de domeincontroller veel **servicetickets** vraagt. Er bestaat een specifiek
event voor "er werd een serviceticket aangevraagd".
</details>

<details markdown="1">
<summary>Duwtje 2</summary>

Modern Kerberos verkiest sterke (AES) versleuteling. Aanvallers forceren vaak een
zwakkere, oudere cipher omdat die sneller offline te kraken is. Een plotse
voorkeur voor de zwakke is een signaal.
</details>
