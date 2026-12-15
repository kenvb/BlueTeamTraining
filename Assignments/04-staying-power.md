# Opdracht 04 — Blijven plakken

## Scenario

Domein: `lab.local`. Je zit in het SOC-team.

Bij een routinecontrole merkte een IT-beheerder op een van de werkstations een
service op die hij niet herkende — "Windows Update Helper" — en die zag er niet
helemaal pluis uit. Hij heeft het druk en schoof het door naar de SOC:
"waarschijnlijk niks, kun jij eens kijken?"

Jij vermoedt dat het misschien wél iets is. Enkel de domeincontroller en het
werkstation sturen hun logs door naar Splunk.

## Je opdracht

Zoek uit wat er op dat werkstation gebeurd is en of een aanvaller zichzelf heeft
ingericht om **toegang te behouden**. Schrijf je bevindingen uit. Probeer deze
vragen te beantwoorden:

1. Wat veranderde er rond het tijdstip dat die service verscheen nog meer op de
   host? Kijk verder dan de ene service die de beheerder opmerkte.
2. Maakte iemand een **nieuw account** aan, een **nieuwe geplande taak**, of
   wijzigde iemand iets waardoor een programma **automatisch start** bij het
   opstarten of aanmelden?
3. Verschillende van deze mechanismen delen een doel. Welk doel, en waarom zou
   een aanvaller de moeite doen om er meer dan één te plaatsen?
4. Is er iets verdachts aan **wat** de service of de taak eigenlijk start wanneer
   ze draait?
5. Wie/wat heeft dit opgezet, met welke rechten, en wanneer? Wat moet het bedrijf
   verwijderen om de aanvaller volledig buiten te zetten?

## Spelregels

- Geen event-ID's of kant-en-klare zoekopdrachten — jij vindt het spoor.
- Onderbouw elke conclusie met bewijs.
- Denk aan **autostart-locaties**: alle plekken waar Windows iets voor je draait
  zonder dat er opnieuw om gevraagd wordt.

## Hints (enkel als je vastzit)

<details markdown="1">
<summary>Duwtje 1</summary>

"Persistentie" is het concept. Klassieke plekken: nieuwe lokale accounts, nieuwe
services, geplande taken en register-"Run"-sleutels. Elk laat zijn eigen soort
event na.
</details>

<details markdown="1">
<summary>Duwtje 2</summary>

Een legitieme service wijst meestal naar een echt programma. Wees wantrouwig
tegenover een service of geplande taak wiens taak het is om een scripting-engine
zoals PowerShell te starten.
</details>
