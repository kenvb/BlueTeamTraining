# Opdracht 02 — Druk verkeer bij het aanmelden

## Scenario

Je bent SOC-analist bij een middelgroot bedrijf. Het domein is `lab.local`.

Vanochtend stuurde de helpdesk een vage klacht door: een paar medewerkers van
Sales en HR hadden het gevoel dat er "met hun account was aangemeld" — niets
concreets, gewoon een onderbuikgevoel dat er iets niet klopte. Het management
vroeg de SOC om er snel even naar te kijken voor het een groter probleem wordt.

Je hebt volledige toegang tot de logs van het bedrijf in Splunk. Enkel de
domeincontroller en het werkstation van de gebruiker sturen hun logs daarnaartoe
door.

## Je opdracht

Onderzoek of er de voorbije dagen iets verdachts is gebeurd met het aanmelden
van gebruikers, en schrijf je bevindingen uit. Probeer specifiek deze vragen te
beantwoorden:

1. Zit er een patroon in de aanmeldactiviteit dat eerder op een aanval wijst dan
   op normaal, dagelijks aanmelden? Zo ja, beschrijf het in je eigen woorden.
2. Waar kwam de activiteit vandaan (welke host / welk adres)?
3. Welke gebruikersaccounts werden **geviseerd**, en — belangrijker nog — werd er
   effectief één **gecompromitteerd**? Hoe zie je het verschil tussen een
   mislukte en een geslaagde poging?
4. Wanneer gebeurde het ongeveer, en over welke periode?
5. Als dit echt was, wat zou je het bedrijf aanraden als volgende stap?

## Spelregels

- Niemand vertelt je welke events of zoekopdrachten je moet gebruiken — dat
  uitzoeken *is* net de oefening. Begin breed en versmal daarna.
- Leg je redenering uit, niet enkel je conclusie. "Ik zocht naar X, zag Y, wat
  betekent dat Z" is wat we willen zien.
- Een detail fout hebben mag, zolang je redenering klopt en je het bewijs kan
  tonen waarop je je baseerde.

## Hints (enkel als je vastzit)

<details markdown="1">
<summary>Duwtje 1</summary>

Denk na over hoe een aanmelding er in de logs uitziet wanneer ze *mislukt*
tegenover wanneer ze *slaagt*. Een aanvaller die wachtwoorden raadt, levert een
heel herkenbaar patroon op.
</details>

<details markdown="1">
<summary>Duwtje 2</summary>

Eén bron die met veel verschillende accounts praat op korte tijd, is iets anders
dan één persoon die een paar keer zijn eigen wachtwoord verkeerd typt. Kan je het
aantal unieke accounts per bron tellen?
</details>
