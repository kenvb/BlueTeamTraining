# Opdracht 01 — Iemand kijkt rond

## Scenario

Domein: `lab.local`. Je zit in het SOC-team.

Op een van de werkstations van het bedrijf ging een EDR-alarm af dat zichzelf
daarna weer uitschakelde — lage betrouwbaarheid, automatisch afgesloten. Je
teamlead neemt geen genoegen met "het is vanzelf weggegaan" en wil dat iemand
bekijkt wat die machine rond het tijdstip van het alarm precies aan het doen was.
Er werd niets geblokkeerd, dus áls er iets slechts gebeurd is, dan is het ook
echt gebeurd.

Enkel de domeincontroller en het werkstation sturen hun logs door naar Splunk.

## Je opdracht

Bekijk de activiteit op dat werkstation rond het alarm en beslis of ze onschuldig
was, dan wel of iemand (of iets) de **omgeving aan het verkennen** was. Schrijf je
bevindingen uit. Probeer deze vragen te beantwoorden:

1. Welke commando's of programma's werden er in dat tijdsvenster op de host
   uitgevoerd? Zit er een rode draad in?
2. Eén zo'n actie op zich kan volkomen normaal zijn. Samen genomen, en snel na
   elkaar, vertellen ze dan een ander verhaal? Welk verhaal?
3. Waar was de actor blijkbaar in **geïnteresseerd** — de machine zelf, de
   accounts in het domein, bevoorrechte groepen, andere computers, het netwerk?
4. Lijkt dit op een mens die commando's typt, of op routinematige
   achtergrond-/automatische activiteit? Waaruit leid je dat af?
5. Als dit een aanvaller is, in welke fase van een inbraak zit je dan
   vermoedelijk — en wat zou je verwachten dat ze **daarna** proberen?

## Spelregels

- Niemand geeft je de event-ID's of de zoekopdrachten. Zoek het zelf uit.
- Toon je redenering en het bewijs achter elke conclusie.
- Let op **volgorde en timing**, niet enkel op de losse events.

## Hints (enkel als je vastzit)

<details markdown="1">
<summary>Duwtje 1</summary>

Telemetrie over het aanmaken van processen is hier je beste vriend. Wat werd er
gestart, door welk bovenliggend proces, onder welke gebruiker, en in welke
volgorde?
</details>

<details markdown="1">
<summary>Duwtje 2</summary>

Aanvallers die net ergens zijn binnengeraakt, stellen vaak dezelfde vragen als
een nieuwe beheerder: wie ben ik, wat mag ik, wie heeft hier de leiding, wat
staat er nog op het netwerk? Zoek naar de tools die die vragen beantwoorden.
</details>
