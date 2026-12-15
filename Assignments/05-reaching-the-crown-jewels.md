# Opdracht 05 — Naar het kroonjuweel

## Scenario

Domein: `lab.local`. Je zit in het SOC-team, en deze is menens.

De voorbije dagen zag je vreemde activiteit op een werkstation. Nu denkt een
senioranalist dat de aanvaller gestopt is met rommelen op de client en het op de
**domeincontroller** zelf gemunt heeft — de server die de sleutels tot het hele
domein in handen heeft. Als ze daar voet aan de grond hebben, loopt elk account
in het bedrijf gevaar.

Jouw taak is dit te bevestigen of uit te sluiten. Enkel de domeincontroller en
het werkstation sturen hun logs door naar Splunk. Dit onderzoek voert je over **meer dan
één machine**.

## Je opdracht

Traceer wat er gebeurd is en bepaal of de aanvaller de domeincontroller bereikt
heeft en wat hij daar probeerde te doen. Schrijf je bevindingen uit. Probeer deze
vragen te beantwoorden:

1. Vind je activiteit die **op het werkstation begint en op de domeincontroller
   eindigt**? Hoe zijn die twee met elkaar verbonden?
2. Hoe werd er op afstand code uitgevoerd op de server — welk mechanisme, en welk
   account werd gebruikt? Hoort dat account dit te doen?
3. Eenmaal op de DC, waar ging de aanvaller achteraan? Er is een bijzonder
   gevoelig proces in Windows dat inloggegevens in het geheugen bewaart — zijn er
   aanwijzingen dat iemand het probeerde aan te raken?
4. Slaagde de poging, of werd ze **geblokkeerd** door een verdediging op de
   server? Hoe zie je dat, en verandert het hoe ernstig dit is?
5. Waarom is een domeincontroller de slechtst denkbare plek voor zoiets, en wat
   is je aanbevolen respons?

## Spelregels

- Geen event-ID's, geen kant-en-klare zoekopdrachten. Jij legt de verbanden.
- Dit is een onderzoek over **twee hosts**. Bewijs op de client verklaart het
  *hoe*; bewijs op de server toont de *impact*. Je hebt beide nodig.
- Onderbouw alles met de logs. Wees duidelijk over wat je kan bewijzen tegenover
  wat je afleidt.

## Hints (enkel als je vastzit)

<details markdown="1">
<summary>Duwtje 1</summary>

Begin op de client: heeft iets daar **expliciet** de inloggegevens van een
account gebruikt om de server te bereiken? Flip daarna naar de server: is er een
**netwerk-aanmelding** en een **binnenkomende verbinding** vanaf het adres van de
client, en activiteit van de service die PowerShell-sessies op afstand uitvoert?
</details>

<details markdown="1">
<summary>Duwtje 2</summary>

Het "proces dat inloggegevens in het geheugen bewaart" is `lsass.exe`. Het
dumpen ervan is een topdoel van aanvallers. Zoek naar iets dat er een handle op
opent — of naar een beveiligingsproduct dat meldt dat het net dát blokkeerde.
</details>
