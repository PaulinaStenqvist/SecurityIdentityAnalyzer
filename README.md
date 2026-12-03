# Security Identity & Event Analyzer

PowerShell-verktyg för att läsa simulerade användarkonton från CSV och autentiseringshändelser från JSON, koppla ihop identiteter och rapportera regelbaserade säkerhetsfynd. Fynden är signaler för granskning, inte bekräftade incidenter.

## Projektstruktur

```text
SecurityIdentityAnalyzer/
├── input/
│   ├── users.csv
│   └── events.json
├── scripts/
│   └── analysis.ps1
├── output/                 # Skapas/används av scriptet; rapporter är genererade
├── .gitignore
└── README.md
```

## Krav och beroenden

- Windows PowerShell 5.1 eller PowerShell 7 eller senare.
- Inga externa moduler krävs.
- Indatafilerna i den här övningen är simulerade. Lägg aldrig riktiga kundloggar, autentiseringsuppgifter eller hemligheter i ett publikt repository.

## Körning

Kör från projektroten:

```powershell
.\scripts\analysis.ps1
```

Scriptet hittar `input/` och `output/` i förhållande till sin egen plats, så det går även att starta från en annan aktuell mapp. För testning går det att ange projektroten uttryckligen:

```powershell
.\scripts\analysis.ps1 -ProjectRoot 'C:\path\to\SecurityIdentityAnalyzer'
```

Vid lyckad körning skriver scriptet ut kontosammanställningen och fynden. Vid indata- eller skrivfel returnerar det felkod och skriver ett felmeddelande. Rapporter från föregående körning tas bort innan en ny analys startar, så en misslyckad körning inte lämnar gamla rapporter som ser aktuella ut. Körloggen bevarar tidigare körningar.

## Indata och identitetsmatchning

`input/users.csv` ska innehålla `username`, `last_login`, `status` och `role`. `input/events.json` ska innehålla ett `events`-fält med händelser som har `user`, `access`, `ip`, `mfa` och `timestamp`.

Händelser kopplas till konton via användarnamn efter trimning av blanksteg och jämförelse utan hänsyn till versaler/gemener. Dubbletter av användarnamn efter normalisering avvisas. En händelse vars användarnamn inte finns i CSV-filen behandlas som okänd; det betyder inte i sig att kontot är obehörigt.

## Detektionsregler

| Regel | Villkor | Prioritet |
|---|---|---|
| R1 | Avstängt konto har lyckad autentisering | HIGH |
| R2 | Administratör har lyckad autentisering med `mfa=false` | HIGH |
| R3 | Händelsens användarnamn saknas i CSV-filen | WARNING |
| R4 | Minst tre misslyckade försök för samma användarnamn och IP-adress | WARNING |
| R5 | Avstängt konto har misslyckad autentisering | WARNING |

R4 sammanfattar försöken över hela exporterade händelselistan och skapar ett fynd per användarnamn/IP-kombination. Den använder inte ett tidsfönster. I verklig drift behöver tidsfönster och datakällans semantik definieras.

## Rapporter

Efter en lyckad körning skapas:

- `output/analysis.log` – tidsstämplad körlogg med indata, antal poster, regelträffar, exportstatus och tekniska fel.
- `output/security_report.csv` – en rad per fynd med `RuleID`, `Username`, `IPAddress`, `Priority` och `Description`.
- `output/findings.json` – samma fynd som JSON-objekt med fälten `rule_id`, `username`, `ip_address`, `priority` och `description`.

CSV- och JSON-rapporterna ersätts vid varje körning. De ska inte checkas in; `.gitignore` utesluter dem och körloggen.

## Verifiering

Med de medföljande simulerade indatafilerna förväntas:

- 8 användarkonton: 6 aktiva, 2 inaktiverade.
- 3 administratörskonton, varav 2 aktiva.
- 10 autentiseringshändelser.
- 6 fynd: R1 Markus, R2 Markus och Oscar, R3 `unknown_user`, R4 Erik och R5 David.

Lösningen har också provats med saknad `users.csv`, saknad `events.json`, ogiltig JSON, en okänd användare och upprepade körningar. Förväntat resultat är ett tydligt fel och en icke-noll felkod för saknade/ogiltiga filer, ett R3-fynd för ett okänt namn och oförändrat antal rapportfynd efter en omkörning.

## Begränsningar och tolkning

- Reglerna är avsedda för övningsdata. Ett fynd ska utredas och är inte automatiskt bevis på en incident.
- `mfa=false` tolkas enligt exportfältet; olika källsystem kan använda värdet på olika sätt.
- R4 räknar över hela exporten, inte över ett tidsfönster.
- Inläsningen kontrollerar att obligatoriska fält finns och har värden. Den validerar ännu inte alla tillåtna värden för `status`, `role` och `access`; felstavade men icke-tomma värden kan därför ge ofullständiga resultat. Tidsstämpeln kontrolleras att den har ett värde men valideras inte mot ett strikt tidsformat.
- Vid körning tas föregående CSV- och JSON-rapporter bort innan indata behandlas. Om en ny körning misslyckas måste felet i loggen åtgärdas och scriptet köras igen för att återskapa rapporterna.

## AI-stöd

AI användes som stöd för att förstå indataformaten, dela upp lösningen i funktioner, implementera regler och rapportexport samt ta fram verifieringsfall. Resultaten kontrollerades mot uppgiftens förväntade antal konton och fynd, och felvägar provades med tillfälliga kopior av indata. AI-genererad kod och slutsatser ska verifieras innan de används med verkliga data.
