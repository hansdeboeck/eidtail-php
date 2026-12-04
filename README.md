# hansdeboeck/eidtail-server

PHP-pakket voor de serverkant van eIDtail. Hiermee controleer je wat een website via de browserextensie van een eID kreeg:

- **aanmelden**: het antwoord van `eidtail.authenticate()` (handtekening, keten naar een vertrouwde CA, OCSP) en een pseudoniem per website;
- **identiteit**: de ruwe kaartbestanden van een Belgische eID uit `readCard({ fields: [..., 'raw'] })`, ondertekend door het Rijksregister;
- **documenten**: een losgekoppelde CMS-handtekening uit `sign({ format: 'cms' })`, en de PAdES-handtekeningen in een PDF.

Standaard vertrouwt het pakket de Belgische eID (Belgium Root CA3, CA4 en CA6). Met de EU Trusted List komen de gekwalificeerde CA's van alle lidstaten erbij.

Vereisten: PHP 8.2 of nieuwer met `ext-openssl`, `ext-sodium`, `ext-json`, `ext-mbstring` en `ext-dom`. Er zijn geen andere afhankelijkheden. Met `ext-curl` worden OCSP-verzoeken via curl verstuurd, anders via `file_get_contents`.

## Installatie

```bash
composer require hansdeboeck/eidtail-server
```

## Aanmelden met eID

Het verloop:

1. de server maakt een uitdaging en bewaart die in de sessie;
2. de pagina vraagt `eidtail.authenticate({ challenge })`; de gebruiker geeft zijn PIN en de kaart ondertekent een bericht met de herkomst van de pagina, de uitdaging en het tijdstip;
3. de pagina stuurt het antwoord ongewijzigd naar de server, die het controleert met `Verifier`.

De `Verifier` bouwt het ondertekende bericht zelf opnieuw op met de herkomst en de uitdaging die jij verwacht. Uit het antwoord komt enkel het tijdstip, en dat moet binnen 5 minuten van nu liggen (instelbaar). Daarna controleert hij de handtekening, dat het certificaat een authenticatiecertificaat is (niet het handtekeningcertificaat), de keten naar een vertrouwde root op het tijdstip van de handtekening, en de intrekkingsstatus via OCSP.

**De uitdaging is eenmalig.** Haal ze uit de sessie zodra je een antwoord controleert, ook als de controle mislukt (in Laravel: `session()->pull()`). Anders kan een onderschept antwoord opnieuw gebruikt worden zolang de tijdmarge loopt.

### Laravel-voorbeeld

```php
// routes/web.php
use App\Models\User;
use HansDeBoeck\Eidtail\Authentication\Challenge;
use HansDeBoeck\Eidtail\Authentication\Verifier;
use HansDeBoeck\Eidtail\VerificationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;

Route::post('/eid/uitdaging', function (Request $request) {
    $challenge = Challenge::generate();
    $request->session()->put('eid_challenge', $challenge);

    return response()->json(['challenge' => $challenge]);
});

Route::post('/eid/aanmelden', function (Request $request) {
    // pull(): de uitdaging is na deze aanvraag weg, ook als de controle mislukt.
    $challenge = $request->session()->pull('eid_challenge');
    if (!is_string($challenge)) {
        return response()->json(['error' => 'GEEN_UITDAGING'], 419);
    }

    try {
        $result = (new Verifier())->verify(
            $request->json()->all(),
            'https://login.voorbeeld.be', // de herkomst van jouw website, niet die uit de aanvraag
            $challenge,
        );
    } catch (VerificationException $e) {
        Log::notice('Aanmelden met eID mislukt', ['code' => $e->getErrorCode(), 'reden' => $e->getMessage()]);

        return response()->json(['error' => $e->getErrorCode()], 422);
    }

    // Herken de gebruiker aan het pseudoniem, niet aan het rijksregisternummer.
    $user = User::firstOrCreate(
        ['eid_pseudonym' => $result->pseudonym],
        ['name' => $result->name ?? 'eID-gebruiker'],
    );

    Auth::login($user);
    $request->session()->regenerate();

    return response()->json(['ok' => true]);
});
```

In de pagina:

```js
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const post = (url, body) =>
  fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrf }, body: JSON.stringify(body ?? {}) });

const { challenge } = await (await post('/eid/uitdaging')).json();
const antwoord = await eidtail.authenticate({ challenge, reason: 'Aanmelden bij het klantenportaal' });
const res = await post('/eid/aanmelden', antwoord);
```

Een kolom `eid_pseudonym` (43 tekens, uniek) volstaat om de gebruiker te herkennen. Het pseudoniem is hetzelfde op elke computer, maar verschilt per website (host), ook tussen subdomeinen.

### Wat er in het resultaat zit

| Veld | Betekenis |
|------|-----------|
| `pseudonym` | pseudoniem voor de host van de verwachte herkomst (zelfde berekening als de app) |
| `country` | land uit het certificaat, bv. `BE` |
| `name`, `givenName`, `surname` | naam uit het certificaat (`name` zonder "(Authentication)") |
| `certificateFingerprint` | SHA-256 van het authenticatiecertificaat; verandert bij een nieuwe kaart |
| `time` | tijdstip van de handtekening |
| `revocation` | `good` (OCSP gecontroleerd) of `unchecked` |
| `nationalNumber` | enkel na `->withNationalNumber()`, anders `null` |

Het rijksregisternummer wordt enkel gebruikt om het pseudoniem te berekenen. Vraag het enkel op met `withNationalNumber()` als je het echt nodig hebt en het mag verwerken.

### Instellingen

```php
use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Revocation\OcspChecker;

$verifier = (new Verifier())
    ->withMaxClockSkew(120)                          // tijdmarge in seconden, beide kanten (standaard 300)
    ->withTrustStore(TrustStore::belgium()->withRoot(file_get_contents('nieuwe-ec-root.pem')))
    ->withRevocationChecker(new OcspChecker(failOpen: true));
```

- **Vertrouwde roots.** Standaard Belgium Root CA3 en CA4 (in `resources/roots`). Met `withRoot()` of `withRoots()` voeg je er toe, met `new TrustStore([...])` vervang je de lijst. Een root moet zelfondertekend zijn en wordt herkend op zijn SHA-256-vingerafdruk. Een root die enkel in de `chain` van de browser zit, wordt nooit vertrouwd.
- **OCSP.** Standaard staat OCSP aan, met de URL uit de authorityInfoAccess van het certificaat. `new OcspChecker('http://ocsp.voorbeeld.be')` gebruikt een vaste URL. Met `failOpen: true` geeft een onbereikbare responder `revocation = 'unchecked'` in plaats van een fout; een ingetrokken certificaat blijft altijd een fout. `NullChecker` zet de controle uit; doe dat enkel tijdens het ontwikkelen.
- **Klok.** `withClock(new FixedClock('2026-11-16T10:20:00Z'))` voor tests.

### Foutcodes

Elke fout is een `VerificationException`. `getMessage()` geeft een Nederlandse uitleg voor je logboek, `getErrorCode()` een vaste code:

| Code | Wanneer |
|------|---------|
| `MALFORMED` | onvolledig of ongeldig antwoord |
| `ORIGIN_MISMATCH` | het antwoord is voor een andere website |
| `CHALLENGE_MISMATCH` | een andere uitdaging dan die in de sessie |
| `EXPIRED_TIME` | het tijdstip ligt buiten de tijdmarge |
| `SIGNATURE_INVALID` | de handtekening klopt niet |
| `WRONG_KEY_USAGE` | geen authenticatiecertificaat (bv. het handtekeningcertificaat) |
| `CHAIN_UNTRUSTED` | geen geldige keten naar een vertrouwde root |
| `CERTIFICATE_EXPIRED`, `CERTIFICATE_NOT_YET_VALID` | een certificaat was niet geldig op dat moment |
| `REVOKED` | het certificaat is ingetrokken |
| `REVOCATION_UNKNOWN` | de OCSP-responder kent het certificaat niet |
| `REVOCATION_FAILED` | OCSP kon niet uitgevoerd worden (netwerk, ongeldig of verouderd antwoord) |
| `DIGEST_MISMATCH` | de hash van de inhoud verschilt (CMS, PDF, foto, vertrouwenslijst) |
| `NO_SIGNATURE` | de PDF of de vertrouwenslijst bevat geen handtekening |
| `UNSUPPORTED` | een algoritme dat het pakket niet ondersteunt |

Fouten in jouw eigen invoer (een herkomst zonder https, een uitdaging met een ongeldig formaat) geven een `InvalidArgumentException`.

## Pseudoniem zelf berekenen

```php
use HansDeBoeck\Eidtail\Pseudonym;

Pseudonym::derive('90010128530', 'BE', 'https://login.voorbeeld.be');
// "Pc4bUUHsMjr8OyIGZCUtorZvy3m07WFPBj4CyeHJDes"
```

Enkel voor https. Elke berekening kost zo'n 0,1 seconde en 32 MB geheugen (scrypt N = 32768, r = 8, p = 1), zoals in de app. libsodium krijgt een limiet van 64 MB; houd daar rekening mee bij `memory_limit`.

## Identiteit controleren

Vraag in de pagina `raw` mee en stuur het resultaat naar de server:

```js
const data = await eidtail.readCard({ fields: ['identity', 'address', 'raw'], reason: 'Klantgegevens invullen' });
await post('/eid/identiteit', data);
```

```php
use HansDeBoeck\Eidtail\Identity\Verifier as IdentityVerifier;

$identity = (new IdentityVerifier())->verify($request->json()->all());

$identity->surname;          // "Specimen"
$identity->firstNames;       // "Alice Geldig"
$identity->dateOfBirth;      // "1990-01-01"
$identity->gender;           // "M" of "F"
$identity->nationality;
$identity->nationalNumber;
$identity->cardNumber;
$identity->validityEnd;      // "2034-06-01"
$identity->address?->streetAndNumber;
$identity->address?->zipCode;
$identity->address?->municipality;
```

Gecontroleerd wordt: het Rijksregistercertificaat is rechtstreeks uitgegeven door een vertrouwde root en nu geldig, de handtekening over het identiteitsbestand, en die over het adresbestand (zonder de afsluitende nullen) samen met de identiteitshandtekening. Stuur je ook `photo` mee, dan wordt de foto vergeleken met de hash in het identiteitsbestand (`photoVerified`). De handtekeningen worden geprobeerd met SHA-256, SHA-1, SHA-384 en SHA-512, en bij EC zowel in DER als in r||s.

Alle velden komen uit de ondertekende bestanden, nooit uit de JSON die de browser er zelf van maakte: die kan de gebruiker aanpassen.

Let op: deze controle bewijst dat de gegevens van een echte kaart komen, niet dat de persoon aan de computer de kaarthouder is of dat de gegevens nieuw zijn. Een kopie van de bestanden blijft geldig. Combineer met aanmelden (PIN) als dat belangrijk is.

## CMS-handtekening controleren

```js
const sig = await eidtail.sign({ data: pdfBytes, hashAlgorithm: 'SHA-256', format: 'cms', documentName: 'contract.pdf' });
// stuur sig.cms en het document naar de server
```

```php
use HansDeBoeck\Eidtail\Signature\CmsVerifier;

$result = (new CmsVerifier())->verify($cms, $pdfBytes);   // $cms: base64, PEM of DER

$result->signerName;          // "Alice Specimen (Signature)"
$result->signerSerialNumber;  // rijksregisternummer uit het certificaat
$result->signingTime;         // DateTimeImmutable of null
$result->nonRepudiation;      // true voor het handtekeningcertificaat van de eID
$result->chain;               // [ondertekenaar, CA, root] als Certificate-objecten
$result->revocation;          // "good" of "unchecked"
```

Gecontroleerd wordt: messageDigest tegen de hash van de inhoud, contentType, signingCertificateV2 als dat aanwezig is, de handtekening over de ondertekende attributen, de keten naar een vertrouwde root en OCSP. Standaard moet de keten nu geldig zijn; geef een derde argument mee om op een ander tijdstip te controleren. `signingTime` is wat de computer van de ondertekenaar opgaf, geen vertrouwd tijdstempel.

## Handtekeningen in een PDF controleren

```php
use HansDeBoeck\Eidtail\Pdf\PadesVerifier;

$result = (new PadesVerifier())->verify($pdfBytes);

$result->valid();                // elke handtekening klopt en de laatste dekt het hele bestand
$result->modifiedAfterSigning(); // er staat iets in het bestand na de laatste handtekening
foreach ($result->signatures as $signature) {
    $signature->subFilter;       // "ETSI.CAdES.detached" of "adbe.pkcs7.detached"
    $signature->coversWholeFile;
    $signature->name;            // /Name, /Reason, /Location en /M (time) uit de PDF
    $signature->result;          // CmsResult, of null
    $signature->error;           // VerificationException, of null
}
```

Per handtekening wordt het `/ByteRange` gelezen, de CMS in `/Contents` gecontroleerd over precies die bytes (handtekening, keten, OCSP) en nagegaan of ze het hele bestand dekt. De keten moet geldig zijn op het tijdstip `/M` van de handtekening; geef een tweede argument mee voor een ander tijdstip. Een PDF zonder handtekening geeft `NO_SIGNATURE`.

## EU Trusted List

```php
use HansDeBoeck\Eidtail\TrustedList\TrustedLists;

$lists = new TrustedLists(storage_path('app/eidtail/trusted-lists.json'));
$lists->refresh();               // geplande taak, bv. dagelijks; ['updated' => [...], 'failed' => [...]]
$trust = $lists->trustStore();   // of ->trustStore(['BE', 'EE', 'LU'])

$verifier = new Verifier($trust);
```

`refresh()` haalt de Europese lijst van lijsten op en controleert haar XML-handtekening met de certificaten van de Europese Commissie die in het pakket zitten (`resources/lotl`), en met de certificaten die een eerder gecontroleerde lijst aankondigde. Daarna elke nationale lijst, gecontroleerd met de certificaten die de lijst van lijsten voor dat land vermeldt. Uit elke nationale lijst komen de gekwalificeerde CA's (`CA/QC`, status `granted`). Een land dat niet lukt, houdt zijn laatste goede versie; lukt de lijst van lijsten zelf niet, dan blijft de cache ongewijzigd en gooit `refresh()` een uitzondering. `summary()` toont per land het aantal CA's, het volgnummer en de volgende update.

De lijst bevat ook CA's die geen identiteitskaarten uitgeven (bv. voor zegels of websitecertificaten). Wie enkel kaarten wil aanvaarden, beperkt de landen of gebruikt `TrustStore::belgium()`.

## Wat niet kan, en waar je op moet letten

- **Belgium Root CA3 verloopt op 28 januari 2028**, CA4 op 22 oktober 2032 en CA6 op 3 juni 2040. Kaarten onder een verlopen root worden geweigerd.
- **Een pseudoniem is geen anonimiteit.** Er zijn maar ongeveer 36 miljoen geldige rijksregisternummers. scrypt maakt terugrekenen duur, maar niet onmogelijk, en wie de geboortedatum en het geslacht kent, heeft nog maar een paar honderd pogingen nodig. Vraag dus niet tegelijk `pseudonym` en `identity` als je de identiteit niet nodig hebt. Zie de README in de root van de repository.
- **De uitdaging bewaren en eenmalig maken is jouw taak.** Het pakket heeft geen opslag.
- **OCSP** is getest tegen `openssl ocsp`, nog niet tegen de echte responder van de Belgische eID. Een ingetrokken kaart wordt enkel herkend als OCSP aan staat.
- **CMS**: enkel losgekoppelde handtekeningen met één ondertekenaar, RSA PKCS#1 v1.5 of ECDSA; geen RSA-PSS en geen tijdstempels (CAdES-T, PAdES-T).
- Getest met de simulatorkaart van eIDtail en een test-PKI, nog niet met echte kaarten.

## Ontwikkelen

```bash
composer install
composer test
```

De tests gebruiken `tests/fixtures/simulator.json`, gemaakt met `node scripts/php-fixtures.js` in de eidtail-repo (met de simulatorkaart van de app). De OCSP-tests starten een `openssl ocsp`-responder op een vrije poort en worden overgeslagen als `openssl` er niet is.

## Licentie

MIT.
