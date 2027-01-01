# DIFFERENZE — cosa cambia rispetto alle versioni d'origine

Nucleo v0.1.0, 25/11/2026. Per ogni funzione: la fonte (file e commit), cosa è rimasto uguale, cosa è cambiato e perché.

## which_absolute — `nucleo/programs.py`

Fonte: cryptovalid, commit f7883c9 (0.29.0 in preparazione, non ancora rilasciata il 25/11/2026), `verifier.py` riga 429
(`which`).

Uguale: si scarta una risposta di `shutil.which` che non è assoluta e si cercano solo le cartelle assolute di PATH
(su Windows con le estensioni di PATHEXT); il file deve esistere ed essere eseguibile.

Cambiato:

1. **Solo un nome nudo.** `which_absolute("./openssl")`, `"a/b"`, `"a\\b"`, `""`, `"."`, `".."`, un NUL e (su Windows) i
   due punti danno `ValueError`; un tipo diverso da `str` dà `TypeError`. In f7883c9 un nome con un separatore passava a
   `shutil.which`, che lo cerca relativo alla cartella corrente: la regola «mai la cartella corrente» si aggirava
   passando un percorso. Chiuso per costruzione: un nome di programma, e basta.
2. **Windows, nome con estensione.** `which_absolute("tool.exe")` cerca `tool.exe` così com'è, come fa `shutil.which`.
   In f7883c9, scartata la risposta relativa, il secondo giro cercava `tool.exe.COM`, `tool.exe.EXE`… e non trovava
   niente. Il test `test_a_name_with_its_extension` lo misura sul codice vecchio (controllo positivo, solo Windows).
3. **Windows, assoluto vuol dire con il disco.** Una voce di PATH come `\tools` è una cartella del disco CORRENTE
   (quello della cartella corrente). `ntpath.isabs("\\tools")` risponde `True` fino a Python 3.12 e `False` da 3.13
   (misurato con `ntpath` su 3.9, 3.11 e 3.13): in f7883c9 la stessa voce era cercata o no a seconda del Python. Qui una
   voce, e la risposta di `shutil.which`, valgono solo con disco o con server e condivisione (`C:\…`,
   `\\server\share\…`). La regola è scritta nel nucleo e non chiesta a `ntpath`: anche `ntpath.splitdrive` cambia con il
   Python (`\\server` senza condivisione ha un «disco» da 3.11 e non in 3.9; il 25/11/2026, su 42 133 percorsi generati, `isabs` più
   `splitdrive` davano 4 000 risposte diverse tra 3.9 e 3.11 e altre tra 3.11 e 3.12; la regola del nucleo nessuna).

## run_program — `nucleo/programs.py`

Nuova: nelle fonti non c'era una funzione unica (cryptovalid `_run_openssl`, ap2 `subprocess.run(cmd…)` sparsi).
argv[0] è un nome nudo cercato con `which_absolute`; niente shell; `env` obbligatorio e usato da solo (anche `{}`);
`timeout` obbligatorio, maggiore di 0 e al più 2 000 000 secondi (circa 23 giorni: `poll()` prende al massimo 2^31−1
millisecondi; infinito e 1e30 → `ValueError`, non un `OverflowError` dall'interno di subprocess); stdin vuoto
(`DEVNULL`) se non si passa `input`, così il programma non legge lo stdin del chiamante; uscita ed errori catturati
come bytes. Programma assente → `FileNotFoundError`. Il codice di uscita lo legge il chiamante.

**Windows, file batch.** Un programma trovato come `.bat` o `.cmd` è un `ValueError`: il sistema lo passa a `cmd.exe`,
che legge gli argomenti con le regole di una shell anche con `shell=False` (documentazione di `subprocess`, «Security
Considerations», letta il 25/11/2026 per Python 3.9, 3.13 e main). `which_absolute` lo nomina ancora, perché PATHEXT
lo comprende; è `run_program` che non lo avvia.

Nota per Windows: con `env={}` molti programmi non partono (Python stesso chiede `SystemRoot`); spetta al chiamante
mettere nell'ambiente ciò che serve, per nome.

**v0.1.1 (29/11/2026; misurato il 28/11): un argomento non esce più dall'errore di tempo scaduto.** In v0.1.0 il
`subprocess.TimeoutExpired` era quello di `subprocess.run`: il suo messaggio ripete l'intero argv, e un argomento può
essere un segreto (una password, un token, un URL con utente e password dati al programma) che finiva nel traceback e
nei log. Ora `cmd` è `[programma]` soltanto, con `timeout`, `output` e `stderr` di prima, e l'eccezione non è
concatenata a quella di subprocess (test `tests/test_secrets.py`, che fallisce su v0.1.0). `output` e `stderr` sono dati
per nome, come fa subprocess: ciò che il figlio ha scritto prima di fermarsi è in quei due attributi, non in `args` né
nel `repr` dell'errore. Un argomento o una variabile che il sistema non sa codificare (un surrogato isolato, che
`json.loads` legge da una sequenza `\ud800`) è un `ValueError` che non lo ripete: su POSIX quello di subprocess era
un `UnicodeEncodeError` con la stringa intera nel `repr`; su Windows ogni stringa si codifica e nulla cambia. Misurato
anche: l'ambiente del chiamante non arriva al figlio (un token in `os.environ` non è nell'ambiente né nell'uscita del
figlio).

## create_exclusive / create_private / private_tmpdir — `nucleo/files.py`

Fonti: cryptovalid `verifier.create_private` (commit 809be6a, identica in f7883c9, `verifier.py` riga 448) e
`owner_only` (riga 369); ap2-evidence-pack `_create_exclusive` e `_private_tmpdir` (commit df398fa e 5df7cb4,
`ap2_evidence.py` righe 2404 e 2424 in 5df7cb4; 2404 e 2423 in df398fa).

Uguale in entrambe e qui: nome casuale `prefisso + 16 esadecimali (+ suffisso)`; `O_CREAT|O_EXCL|O_NOFOLLOW|O_BINARY`;
si ritenta solo `FileExistsError`, al massimo 64 volte; ogni altro `OSError` subito; cartelle `mkdir(…, 0o700)`.

Dove le due versioni differivano, la scelta:

| Punto | cryptovalid | ap2-evidence-pack | Nucleo | Perché |
|---|---|---|---|---|
| Apertura | `O_RDWR` | `O_WRONLY` | `O_RDWR` | chi scrive può anche rileggere (cryptovalid lo usa); nessun costo |
| `O_CLOEXEC` | no | sì | sì | il descrittore non passa ai programmi lanciati dopo |
| Mode del file | sempre 0600 | parametro (0666 per il pacchetto, 0600 per stamp) | `create_exclusive(mode=0o600)` con parametro; `create_private` = 0600 | ap2 ha bisogno di 0666-umask per un file che sostituisce un `open(path,"w")` |
| Nome | `prefisso+hex+suffisso` | `prefisso+hex+".tmp"` | `prefisso+hex+suffisso` | ap2 diventa `suffix=".tmp"`: stesso nome |
| Cartella | `create_private(…, directory=True)`, base obbligatoria | `_private_tmpdir(prefix, base=None)` = `tempfile.gettempdir()` | `private_tmpdir(prefix, base=None)` | una funzione per i file, una per le cartelle, nessun flag |
| Windows | 0600 vale solo come attributo «sola lettura» | idem | `create_private` e `private_tmpdir` impostano la lista d'accesso: una voce, l'utente, controllo totale, niente ereditato (sulla cartella ereditabile, `OICI`) | regola di Roberto 24/11: su Windows l'equivalente dei permessi POSIX è la ACL; viene da `owner_only` di cryptovalid |
| Errori dopo l'apertura | non c'erano passi dopo | idem | se la ACL non si imposta: descrittore chiuso, file o cartella rimossi, errore rilanciato | il descrittore si chiude negli errori |
| Nome già preso, su Windows | `O_EXCL` | idem | anche `lexists` prima di aprire | lì `O_CREAT\|O_EXCL` su un link verso il nulla crea il file a cui punta, e una cartella al nome è `PermissionError` (misurato nella prima CI, run 45583189095, Python 3.9–3.14); il nome ha 64 bit casuali, fra il controllo e l'apertura non è prevedibile |
| Prefisso/suffisso | non controllati | idem | un separatore o un NUL → `ValueError`, niente creato; su Windows anche un nome che il sistema riserva (i due punti, un jolly, un carattere di controllo, punto o spazio finale, un nome di dispositivo prima del primo punto) | `tempfile.mkstemp(prefix="sub/")` crea in un'altra cartella (misurato nel test); su Windows `os.path.join("D:\\dir", "C:nome")` è `C:nome` (la cartella sparisce), `a:nome` è un flusso del file `a`, `NUL.x` è il dispositivo NUL prima di Windows 11; le regole sono quelle di `ntpath.isreserved` di Python 3.13, confrontate nel test su nomi generati |

Mutante sopravvissuto e perché: togliere `O_NOFOLLOW` non fa fallire nessun test, perché con `O_CREAT|O_EXCL`
l'apertura rifiuta già un link nel punto del nome (POSIX lo richiede; Windows non conosce `O_NOFOLLOW`, vedi sopra). Resta come seconda cintura, dichiarata.

## json_loads_bounded — `nucleo/jsonio.py`

Fonte: cryptovalid f7883c9, `verifier.py` righe 1027–1075 (`json_nesting_depth`, `JsonTooDeep`, `JsonTooDeepToRead`,
`json_loads_bounded`, SPEC §30).

Uguale: scansione lineare dei caratteri (stringhe saltate, escape rispettati), bytes decodificati come fa `json.loads`
(`json.detect_encoding`, `surrogatepass`) PRIMA di contare; eccezione `JsonTooDeepToRead` che è insieme `ValueError` e
`RecursionError`.

Cambiato: la profondità massima è il parametro `max_depth` (512 di default, come `MAX_JSON_DEPTH` di cryptovalid);
un valore non intero, negativo o `bool` → `ValueError`. **Lo spazio di pila per il parser è dentro la funzione**
(`_RecursionHeadroom`, da cryptovalid f7883c9 `verifier.py` riga 830, dove lo tenevano i chiamanti): sotto Python
3.9–3.11 i livelli del parser contano sul limite di ricorsione, e un testo di 512 livelli letto da 600 frame di
profondità era un `RecursionError` nudo (3.9 e 3.11) ma era letto sotto 3.13; ora è letto ovunque, e il limite torna
com'era alla fine. Vale fino a 512 livelli: con `max_depth` più alto, oltre 512 decide il parser di ogni Python.
Misurato: la scansione di un testo di ~4 milioni di caratteri alloca meno di 64 KiB (tracemalloc, test
`ConstantMemory`).

**v0.1.1 (29/11/2026; misurato il 28/11): un testo che non è nella sua codifica non esce più dall'errore.** In v0.1.0 il
`UnicodeDecodeError` era quello del decodificatore, il cui `object` è il testo intero, mostrato da `repr` (e da ogni log
con `%r`): un file di chiave o un token letto come bytes usciva tutto. Ora l'errore ha lo stesso tipo, lo stesso
messaggio e le stesse posizioni, e `object` tiene soltanto i byte rifiutati, al loro posto (prima di loro, zeri). Il
`JSONDecodeError` di `json` non ripete il testo né nel messaggio né nel `repr`; il suo attributo `doc` lo tiene, come
lo definisce Python, e non è cambiato.

## json_loads_strict — `nucleo/jsonio.py` (0.2.0, 07/12/2026)

Modelli letti (non copiati): `core/strict_json.py` di OMEGA (`loads`, 07/11/2026) e `loads_strict` di omega-evidence
(`omega_evidence/ledger.py`). Regola scritta nel README («Strict JSON», versione 0.2.0), con fonti e data.

Uguale a OMEGA: un motivo da un elenco chiuso; BOM e bytes non UTF-8 rifiutati; nomi ripetuti, costanti NaN/Infinity,
numeri non finiti rifiutati; profondità contata prima del parser; l'eccezione è un `ValueError`.

Diverso, e perché: nomi dei motivi in inglese come il resto del nucleo; testo dopo il valore ha un motivo suo
(`trailing_data`); interi oltre 4300 cifre rifiutati da noi prima di `int()`, anche se il processo ha tolto o abbassato
il limite di Python (CVE-2020-10735); surrogati e non-caratteri cercati sui valori letti (una coppia corretta diventa
un solo carattere: ciò che resta è solitario); non-caratteri rifiutati come vuole RFC 7493 §2.1 (OMEGA non li
rifiuta); niente limite ±(2^53-1) né divieto dei float come in omega-evidence: sono regole di quel formato, non di
JSON. Come `json_loads_bounded` 0.1.1: `_RecursionHeadroom` intorno al parser, e nessun errore ripete il testo — ogni
`JsonRefused` è sollevato fuori dal gestore dell'errore che lo causa (il `UnicodeDecodeError` concatenato porterebbe
il testo intero) e per i numeri il dettaglio è la lunghezza, non le cifre. Misurato con tre mutanti: sollevare dentro
il gestore (4 casi trovati da test_secrets), il dettaglio con le cifre (trovato da test_jsonio_strict), il dettaglio
con `e.doc` (5 casi trovati da test_secrets).

Usato da `nucleo_sync.read_manifest` al posto di `json_loads_bounded` con il proprio controllo dei duplicati: i motivi
del manifesto restano `manifest_duplicate_key:<nome>`; gli altri diventano `manifest_unreadable:<motivo>` (prima
`manifest_unreadable:<classe dell'eccezione>`; per la profondità `JsonTooDeepToRead`, ora `too_deep`).

## canonical_json — `nucleo/canonical.py`

Due funzioni, ognuna chiamata per nome:

- `canonical_json_sorted_ascii(value)`: `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
  Stessi bytes, su 2000 valori casuali (test generativo), dell'espressione `json.dumps(v, sort_keys=True,
  separators=(",", ":")).encode()` che usano `_canon` di ap2 e `canonical_payload` di cryptovalid (quest'ultima dopo
  aver tolto da una riga `self_hash` e i campi di attestazione: quel passo resta al chiamante).
  **Cambiato:** `allow_nan=False`. La forma di oggi scrive `NaN`/`Infinity`, che non sono JSON (RFC 8259 §6); qui sono
  un `ValueError`. Prima di sostituire una funzione locale va controllato che un NaN non possa arrivarci.
- `canonical_json_jcs(value)`: RFC 8785, da aee-verifier commit 0d8cee1 `aee_verifier/jcs.py`, identica tranne il nome
  (`canonicalize` lì). Interi di modulo ≥ 2^53 rifiutati, NaN/Infinity rifiutati, surrogati spaiati rifiutati.

Attenzione: NON sono la stessa forma di `json.dumps(…, ensure_ascii=False)` né di `json.dumps(…, default=str)`, usate
in altri punti dei lavori: quelle restano dove sono.

## Vettori di RFC 8785

RFC 8785 è nello stream Independent Submission. Le IETF Trust Legal Provisions 5.0 (in vigore dal 25/03/2015, lette il
25/11/2026 su trustee.ietf.org) escludono per quello stream sia la licenza sulle parti (§3.c, per §8.c.iii) sia la
licenza BSD dei code component (§4, per §8.f). Quindi nessun vettore, tabella o esempio dell'RFC sta in questo repository
(il test li trova nel testo ufficiale con tre brevi frasi d'ancoraggio; qui sotto è citata una sola coppia di numeri): il test
`tests/test_vectors_rfc8785.py` legge il file ufficiale (`NUCLEO_RFC8785`, scaricato dalla CI da rfc-editor.org,
sha256 `63d52294…ab240`) ed estrae al momento: tabella dell'Appendice B (26 righe: 24 numeri, NaN e Infinity), esempio
del §3.2.2 con i suoi 118 bytes del §3.2.4, vettore d'ordinamento del §3.2.3. Differenza con la fonte: aee-verifier
teneva 23 numeri dell'Appendice B nel test; mancava `43143ff3c1cb0959 → 1424953923781206.2` (arrotondamento al pari),
ora controllato.

## nucleo_sync.py — chiuso anche contro link, pipe e cartelle che nascondono una copia

Nuovo in questo repository (nessuna fonte). Dopo la revisione del 25/11/2026:

- `copy` non scrive mai attraverso un link: ogni file è scritto accanto (`create_exclusive`) e spostato al suo posto
  (`os.replace`). Prima, in una copia esistente dove `files.py` o il manifest erano un link, `shutil.copyfile` scriveva
  il file del nucleo nel bersaglio del link, anche fuori dal repository (misurato), e finiva con un traceback.
  Ogni errore di `copy` è ora un errore d'uso (exit 2) con il suo nome; una cartella che tiene qualcosa che non è del
  nucleo è rifiutata prima di scrivere un file.
- `check` rifiuta un manifest che non è un file regolare PRIMA di aprirlo (una pipe a quel nome non finiva mai), trova
  il manifest anche se è una cartella o ha altre maiuscole, e rifiuta ciò che non può controllare: una cartella che non
  si può elencare (`folder_unreadable`), una cartella-link con un manifest dentro (`copy_behind_a_link`). Prima, con
  una copia buona accanto, usciva 0.
- Non entra, quindi non controlla: cartelle nascoste, `__pycache__`, `node_modules`. Una cartella senza manifest non è
  una copia. Il contenuto di `__pycache__` dentro una copia non è controllato.
- Il commit stampato è quello che il manifest dichiara: `check` confronta i file con il nucleo, non il commit.
- I nomi stampati (chiavi del manifest, file, cartelle) stanno su una riga: un a-capo in un nome non scrive una riga
  `OK` finta, un surrogato spaiato non ferma la stampa.

## Controlli con openssl — `nucleo/openssl.py` (0.3.0, 11/12/2026)

Fonti: ap2 ec5e608, omega-evidence dac3d5b, agent-payment-chain 498b715 (stesso algoritmo, tre copie). **Cambiato:**

- l'avvio passa da `run_program`: ambiente dato dal chiamante, mai la cartella corrente, mai gli argomenti nell'errore;
- crash, tempo scaduto, opzione ignota e programma assente sono tutti `NotRun`; apc non aveva il crash, omega-evidence nemmeno;
- l'opzione ignota conta solo con uscita diversa da 0: con uscita 0 openssl ha risposto;
- un blocco PEM di qualunque altro tipo, non solo `TRUSTED`, fa fermare `anchors_above` (regola di cryptovalid e cra);
- `anchors_above` dà UN cammino fino a una radice, non tutte le ancore che firmano: con due certificati della stessa CA (uno
  senza radice nel file, o firmato SHA-1) la copia di apc dava un esito diverso secondo l'ordine del file (misurato; le altre due hanno lo stesso ciclo);
- `anchors_above` prova ogni cammino (al più 256), non solo il primo che arriva a ciascuna ancora: con due certificati della
  stessa CA, uno con un `pathlen` o un vincolo di nome che rifiuta il cammino, l'ordine del file decideva (12 ordini su 24);
- `ts -verify` senza la riga `Verification:` (configurazione illeggibile), uscita 126/127 (libreria che manca) e LibreSSL che
  avvisa prima del suo file di configurazione sono `NotRun`: nelle copie erano un rifiuto della marca.

Resta fuori: la scelta dei pin uno alla volta di cra e cryptovalid, che usano `-partial_chain` e non hanno bisogno della radice.
`nucleo/mldsa.py`: la prova di ap2 `pqcrypto/sigsuite.py`, con il nome della classe come parametro chiuso.

## Isolamento con CHSH — `nucleo/isolation.py` (0.4.0, 13/12/2026)

Fonte: il prototipo dello studio entanglement del 13/12 (`script/sandbox_isolamento.py`, non in un lavoro pubblicato) e
`core/bell_leak_test.py` di OMEGA (ea382d4e, privato). **Cambiato:** il verdetto non è più `(S-2)/σ > 5` con σ gaussiano
ma la coda binomiale esatta delle vittorie, P(Bin(n, 3/4) >= vinte) (valida anche con memoria fra i giri; più stretta del
limite di Azuma-Hoeffding provato prima, lo stesso test di Merlet Echavarria); il formato delle risposte è
chiuso (una risposta per giro); i programmi si trovano come in `run_program` e si fermano con il loro gruppo di
processi; i bit sono di `secrets` come nel prototipo (`bell_leak_test.py` usa un generatore con seme); accanto a `leak`
c'è `signalling`, un limite di Azuma-Hoeffding sui marginali, al posto di `|z| > 5`; ingressi non uniformi sono rifiutati.
Lavoro altrui sull'idea (nessun codice preso): Merlet Echavarria, SSRN 7634239 (20/10/2026), Zenodo 23425005 (CC BY 4.0,
letto il 13/12: agenti simulati in NumPy, test binomiale esatto); Gallus, Blasiak, Pothos, Entropy 24 (2022) 364;
Tabia et al., arXiv:2503.18949. Citati nel README.

## Beacon Twine — `nucleo/bell_beacon.py` (0.6.0, 18/12/2026)

Nuovo: nessun lavoro aveva un lettore di Twine. cryptovalid (`cryptovalid_beacon.py`, SPEC §19) legge il beacon NIST 2.0
e, sul ramo `drand-20261211`, drand; CURBy era escluso. Fonti lette e non copiate: twine-rs 648c132 (MIT) e
documentation 1fe6af5 (GPL-3.0). **Diverso da twine-rs, per scelta:** twine-rs prende l'algoritmo di firma che la chiave
dichiara; qui la lista è chiusa (solo RS256, RSA di almeno 2048 bit, esponente 65537), e ogni livello ha le chiavi
chiuse. **Uguale:** un CID due volte in `links` è ammesso (l'impulso 84000 di CURBy-Q lo ha). **18/12, secondo giro:**
`not_before` restituisce anche `signature_algorithm` e `time_source`, nomi del registro; `CURBY_STOPPED` dice quali
catene sono ferme (CURBy-Q e NIST-bell-experiment dal 22/08/2025, CURBy-Timestamp dall'08/07/2024). I record di CURBy
non sono nel repository: nessuna licenza sui dati è stata trovata; ci sono solo i CID e gli sha256.

## Registro di algoritmi e fonti di tempo — `nucleo/registry.py` (0.6.0, 18/12/2026)

Nuovo come modulo. Prima, ogni lavoro aveva la sua lista: `SIGNER_DIGESTS` in `nucleo/openssl.py` (digest ammessi
per la firma di una marca), `HASHES` in `bell_beacon.py`, `LUNGHEZZA_FIRMA` in pq-scitt, `ALGORITHMS` in
`cryptovalid_composite.py`, `_SUPPORTED_HASH` in omega-evidence `preservation.py`. Nessuna aveva una data di fine.
**Cosa aggiunge:** una lista chiusa con nome di versione; per ogni firma gli anni di NIST IR 8547 (definitivo, ottobre
2026, Tabella 2: deprecata dopo il 2030, vietata dopo il 2035); `extended`, che aggiunge voci sotto un nome nuovo e non
ne cambia mai una. **Cosa non fa:** non sostituisce quelle liste nei lavori (lo farà ogni lavoro quando copia la 0.6.0);
non dà anni di fine agli hash; non contiene `SHA-224`, `SHA3-224` e gli algoritmi che nessun lavoro usa (FN-DSA, LMS,
XMSS, le composite con RSA): si aggiungono con `extended` o in una versione nuova.
**Lettura dichiarata:** «vietata» qui vuol dire che il nucleo non conta più quella firma come prova se un rinnovo non
la copre; gli anni sono un calendario di un ente pubblico, non una previsione di quando un algoritmo cade.

## Finestra di tempo e rinnovo — `nucleo/longterm.py` (0.6.0, 18/12/2026)

Fonte dell'idea nei lavori dello stesso autore: omega-evidence `omega_evidence/preservation.py` (Apache-2.0; letto il
18/12 nel checkout locale, non copiato), che ha già un rinnovo «in semantica RFC 4998» con un suo formato
(`omega_evidence_record`), l'albero di Merkle su più pacchetti, la chiamata alla TSA e i due modi di rinnovo.
**Uguale:** non è il formato ASN.1 di RFC 4998; ogni marca vale rispetto al tempo della successiva (RFC 4998 §5.3,
passo 2).
**Diverso:**
- un solo modo di rinnovo, il più forte (i dati si ri-hashano sempre: §5.2, «Hash-Tree Renewal»); il rinnovo della
  sola marca non c'è;
- un solo oggetto di dati, senza albero: chi ne ha molti dà l'impronta del suo albero;
- nessuna rete, nessun file, nessun orologio, nessuna crittografia oltre agli hash: la marca la verifica chi chiama
  (con la regola «A check by openssl»), e dice su quali algoritmi poggia;
- gli anni del registro: un anello rinnovato dopo che un suo algoritmo era vietato è `renewed_too_late`, l'ultimo
  anello vietato all'anno della verifica è `expired`. omega-evidence ha `renewal_due(record, weak_algs)`, con la lista
  data da chi chiama;
- un rinnovo usa un hash di almeno 384 bit (ETSI TS 119 312 V2.1.1, §5.2.2); il primo anello può essere la marca
  SHA-256 che un lavoro ha già;
- formato JSON chiuso a ogni livello, base64 canonico, al più 64 anelli e 65 536 byte per marca.
(Dalla 0.11.0 lettura e scrittura dell'`EvidenceRecord` ci sono: `nucleo/evidence_record.py`, sezione più sotto.)
**Non fatto, con motivo (18/12/2026):** lettura e scrittura dell'`EvidenceRecord` ASN.1 di RFC 4998 (serve a
scambiare prove con un servizio di conservazione qualificato; nessun lavoro lo fa oggi, e un lettore ASN.1 completo
è un lavoro a sé); una marca con firma post-quantistica (nessuna TSA usata nei test ne emette); la sostituzione di
`preservation.py` con questo modulo in omega-evidence (si fa quando la 0.6.0 è rilasciata, regola del nucleo).

## Chiavi e R di Ed25519 — `nucleo/ed25519_order.py` (0.7.0, 20/12/2026)

Fonti nei lavori dello stesso autore, censite il 20/12 sui rami principali: cryptovalid-opencore `ed25519_order.py`
(0.21.0, AGPL-3.0-or-later) e pq-scitt `src/pq_scitt/ed25519_order.py` (Apache-2.0), con lo stesso codice; omega-evidence
`omega_evidence/signing.py`, omega-cra-evol `omega_cra_evol/signing.py` e ap2-evidence-pack `pqcrypto/sigsuite.py`
(più il verificatore JS), con una tabella fissa delle 8 codifiche di piccolo ordine, delle 2 con il segno su x = 0 e
il rifiuto di y >= p; il prototipo di rigorous-levels (19/12) con i soli 8 punti di piccolo ordine.
**Scelta:** il codice di pq-scitt (licenza Apache-2.0 come il nucleo), con una modifica: `strict_problem` risponde
`key_not_decodable` a una chiave che non è bytes o bytearray PRIMA di leggere la cache (lì, con la cache, None o una
stringa davano TypeError; una lista o un memoryview di una chiave buona già in cache davano None). È il più completo: rifiuta anche le
chiavi di **ordine misto** (una chiave più un punto di piccolo ordine) e una R di piccolo ordine, che le tabelle fisse
non vedono. **Uguale alle tabelle:** gli 8 punti trovati dalla curva sono le 8 codifiche della tabella di
omega-evidence (test). **Diverso:** una chiave di ordine misto, accettata dalle tabelle, qui è `mixed_order_key`;
e una firma con R di piccolo ordine sotto una chiave buona (R = identità, che chi firma può produrre e OpenSSL
accetta: misurato) qui è `small_order_r`; quando un lavoro copia la 0.7.0 il suo verdetto cambia su quelle chiavi e su
quelle firme, e il suo CHANGELOG lo dice.

## Lettura di un file nominato da chi chiama — `files.read_regular` (0.7.0, 20/12/2026)

Fonte: prototipo di rigorous-levels del 19/12, `record._read_file` (dopo NEMESIS: una FIFO senza scrittore bloccava
open() per sempre). **Uguale:** apertura senza blocco, tipo letto dal descrittore aperto, al più un byte oltre la
dimensione. **Diverso:** il prototipo rifiutava solo un file **cresciuto** durante la lettura; qui anche uno
**accorciato** o **riscritto** (dimensione o istante di modifica diversi dopo la lettura, o meno byte della
dimensione), perché quei byte possono essere una parte del file; il limite è controllato prima dell'apertura (intero ≥
0: con NaN il prototipo non rifiutava nessuna dimensione, con -2 leggeva tutto il file); O_NOCTTY. I byte sono letti
due volte e un file con due letture diverse è rifiutato: una riscrittura sul posto di uguale dimensione nello stesso
scatto dell'orologio del file system non cambia né dimensione né istante; due letture uguali non sono un lucchetto.
Errore: `ReadRefused` (sottoclasse di ValueError).

## Chiavi del cammino — `nucleo/openssl.py`, regola 6 (0.8.0, 21/12/2026)

Fonti nei lavori dello stesso autore: pq-scitt `src/pq_scitt/scitt/timestamp.py`, `_problema_chiave` (commit df7d15e,
Apache-2.0), che tiene ogni emittente del cammino, ancora compresa, a RSA di almeno 2048 bit o ECDSA su P-256, P-384,
P-521, con `cryptography`; cvpayment ha la stessa lista, war_verify solo P-256 e P-384 (censimento del 21/12).
**Diverso:**
- la chiave si legge dal DER del certificato con il lettore della regola 5, senza `cryptography`;
- la lista segue ECCG Agreed Cryptographic Mechanisms v3.0 (dicembre 2026), richiamata dai Reg. di esecuzione (UE)
  2025/1929 (TIS-7.6.2-05A) e 2025/1942 (VPR-B-16): senza data RSA di almeno 3000 bit, ECDSA sulle curve concordate
  (P-256, P-384, P-521, brainpoolP256r1/P384r1/P512r1), Ed25519, Ed448, ML-DSA e SLH-DSA puro di 192 e 256 bit; RSA
  da 1900 a 2999 bit fino al 2028-12-31 (data di EU DSS 6.5.2, perché ACM lascia la scadenza agli Stati); RSA da 1024
  a 1899 bit fino al 2019-09-30; esponente RSA dispari con 2^16 < e < 2^256; FRP256v1 è concordata ma né OpenSSL
  3.0.22 né `cryptography` 50.0.1 la leggono: qui è rifiutata; rifiutati anche, benché concordati, DSA con
  log2(p) >= 3000 (ACM v3.0 §4.2 e §5.2), XMSS, LMS e HSS (ACM v3.0 §5.2; ETSI TS 119 312 V2.1.1 §6.2.2.7) e HashSLH-DSA
  nei certificati (TS 119 312 §6.2.2.6): non sono supportati qui, e per loro `weak_key` vuol dire «non ammesso da questo
  nucleo»;
- per l'Italia: le regole tecniche AgID v1.1 (det. 121/2019, §3.1) non danno una lista; le linee guida ACN «Funzioni
  crittografiche - Firme digitali» v1.0 (12/05/2026) dicono RSA-2048 obsoleta da gennaio 2026 e raccomandano almeno 3072
  bit per le chiavi che firmano, senza una data per la verifica di ciò che hanno firmato: la data resta quella di DSS;
- il giudizio è in un giorno `at` (quello della verifica, o della prova di esistenza: il tempo dell'anello successivo
  di `omega-renewal/1`); le date di RSA sono in `registry.KEY_SIZES`;
- il motivo è `weak_key` (INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE di ETSI EN 319 102-1 V1.4.1, §5.2.8.4.1),
  distinto da `not_read`; in pq-scitt la stessa chiave dava «marca non valida»;
- per chi verifica con openssl: `CHAIN` a livello 2 (rifiuta RSA sotto 2048 bit, non secp256k1) e due filtri,
  `admitted_certificates` e `token_with_admitted_certificates`, che danno a openssl solo i certificati di chiavi
  ammesse, poi la verifica con `LOOSE` (livello 1): il cammino che openssl costruisce è fatto di quelle. Un certificato
  debole fuori dal cammino non cambia l'esito; un gemello debole di un certificato del cammino non viene scelto.
  `-show_chain` di `verify` dà solo i nomi (non dice quale di due certificati con lo stesso nome) e `ts -verify` non lo
  ha: per questo il filtro e non la lettura del cammino.
**Diverso da EU DSS 6.5.2 (`constraint.xml`, LGPL-2.1, letto e non copiato), dichiarato:** RSA di 3000 bit e più senza
fine (DSS: 2035-01-01 per RSA, nessuna per RSASSA-PSS); sotto 1024 bit mai (DSS: 786-1023 fino al 2010-08-01); DSS
guarda solo i bit delle curve e prenderebbe secp256k1, qui solo le curve concordate; DSS lascia fuori EdDSA, ML-DSA e
SLH-DSA, qui ammessi come in ACM v3.0 §5.2 (la Nota 52 chiede di combinare ML-DSA con uno schema classico: qui una
chiave ML-DSA da sola è ammessa nel cammino, la combinazione resta al lavoro).
**Non fatto:** le date per dimensione non entrano nelle versioni di `extended` (una tabella della versione del nucleo);
il ricalcolo nei lavori (copia della 0.8.0, filtri, `at`) è di ogni lavoro.

## Digest della firma di una marca — `nucleo/openssl.py`, regola 5 (0.8.0, 21/12/2026)

**Diverso dalla 0.5.0:** SHA-224 è ammesso solo in un giorno `at` prima del 2029-01-01; SHA-512/224 e SHA3-224 in nessun giorno
(ETSI TS 119 312 V2.1.1, Tabella 1, SHA-224 L[2028]; EU DSS 6.5.2, SHA224 2029-01-01); `at` è obbligatorio e per nome,
come in `path_key_problem`; `SIGNER_DIGESTS` diventa un dizionario identificatore -> (nome, bit), le date stanno in
`registry.KEY_SIZES`. **Come DSS:** DSS rifiuta sempre SHA3-224 («Not referenced in ETSI/SOGIS») e
non nomina SHA-512/224, e la Tabella 1 di TS 119 312, che «shall be used» (§5.1), non li contiene: qui sono rifiutati in
ogni giorno, anche se hanno la resistenza di SHA-224 (112 bit). **Diverso da DSS, dichiarato:** SHA-512/256, che
neanche la Tabella 1 della V2.1.1 contiene e DSS non nomina, è ammesso in ogni giorno: il §5.2.1 della V2.1.1 lo nomina,
ACM v3.0 lo accetta («A») e il file leggibile a macchina della V2.2.1 lo mette nella Tabella 1 come «R». Non si segue il 2025
di ECCG «Deprecated ACM mechanisms» v1.0 (scritto per chi sviluppa e valuta prodotti da certificare; «should not be interpreted as an official blacklist») né il «< 2026-01-01»
dell'allegato D, informativo, di TS 119 312: prevalgono la Tabella 1, normativa, e DSS, come per RSA nella regola 6.
**Più severo di DSS, dichiarato:** la politica predefinita di DSS ha `UpdateDate="2026-11-01"` e
`LevelAfterUpdate="WARN"`: dal 2029-01-01 dà un avviso, non un rifiuto (lo stesso per RSA da 1900 a 2999 bit, regola 6);
qui da quel giorno è un motivo.
**Non fatto:** il passaggio di `at` nei lavori che chiamano `weak_token_signature` è di ogni lavoro, alla copia della
0.8.0. Chiamanti contati il 21/12/2026: banco-certo (`bancocerto/witness.py`), omega-cra-evol
(`omega_cra_evol/time_anchor.py`), ap2-evidence-pack (`ap2_evidence.py`), omega-evidence (`omega_evidence/_tsa_keyid.py`);
nei rami di lavoro anche agent-payment-chain (`apc_registry.py`), omega-supply-evidence (`omega_supply/legalita/marca.py`),
omega-spacewatch (`anchor_time.py`), omega-health-companion (`verbale_probatorio.py`).

## Chiavi EdDSA del cammino e chiavi di Ed448 — `nucleo/openssl.py` regola 6, `nucleo/ed448_order.py` (0.9.0, 22/12/2026)

Origine: rilievo R3 di NEMESIS su cryptovalid-opencore (22/12): con una CA fissata di chiave Ed25519 01‖0^31, una foglia
TSA «firmata» 01‖0^63 da chi non ha la chiave della CA è accettata da `openssl verify` e da `cryptography`
(`verify_directly_issued_by`), e una CRL forgiata allo stesso modo è letta come della CA. La regola 6 della 0.8.0
giudicava la chiave per tipo e lunghezza: 32 ottetti Ed25519 qualsiasi passavano.
**Diverso:** `_key` passa ogni chiave Ed25519 a `ed25519_order.key_problem` (il modulo della 0.7.0, come lo ha lasciato la 0.8.0) e ogni
chiave Ed448 a `ed448_order.key_problem`; una chiave rifiutata è il motivo nuovo `eddsa_point`, non `weak_key`, perché
nessuna prova di esistenza la salva. **Ed448:** nessun lavoro dello stesso autore aveva un controllo da copiare
(censimento del 22/12: Ed448 vi compare solo per essere rifiutato); il modulo è scritto da RFC 8032 5.2 (decodifica
5.2.3, addizione 5.2.4) e provato sui punti trovati dalla curva, sulle chiavi dei vettori di RFC 8032 7.4 (lette dal
testo dell'RFC e rifatte con `cryptography` dalle chiavi segrete) e su chiavi generate da `cryptography`. Misura che lo
motiva: con OpenSSL 3.0.22 la chiave (1, 0) di ordine 4 prende R = (1, 0), S = 0 su ogni messaggio e su un
certificato; Ed448 resta nella lista (ETSI TS 119 312 V2.1.1 clausola 6.2, ECCG ACM v3.0 sezione 5.2), con questa
regola. **Non aggiunto:** un controllo di R sulla firma dei certificati: sotto una chiave del sottogruppo chi non ha la
chiave privata non fa verificare un R di ordine piccolo (72 prove con S = 0, 1 e casuale, nessuna accettata, 22/12); il
titolare sì, con S = k·s (R neutro per Ed25519, R = (±1, 0) per Ed448: accettate da OpenSSL e `cryptography`, misurato),
e quella firma consegna il suo scalare segreto a chi la legge (s = S/k mod L).

## Chiavi RSA del cammino: prove di plausibilità di NIST SP 800-89 — `nucleo/openssl.py` regola 6 (0.9.0, 22/12/2026)

Origine: rilievo R11 di NEMESIS sulla 0.9.0 (22/12): una radice RSA il cui modulo è un primo di 3072 bit (e = 65537)
è ammessa dalla regola 6 della 0.8.0, chiunque ne calcola l'esponente privato (d = e⁻¹ mod (n − 1)) e una foglia
firmata così passa `openssl verify` ai livelli 1, 2 e 3. Nessun lavoro dello stesso autore aveva un controllo da
copiare: la regola è scritta dal testo vigente, NIST SP 800-89 (novembre 2006, pagina di csrc.nist.gov letta il 22/12:
nessuna revisione né ritiro; PDF sha256 5fe82a3a38701547d96f3f0e810b7df5637d5c6723b7c30e17bc9caf4b613810) sezione
5.3.3, prove 3–5, a cui rimandano FIPS 186-5 (febbraio 2023, sezioni 3.3 e 5.2 punto 8) e SP 800-56B Rev. 2 (marzo 2019,
riconfermata il 06/01/2026) sezione 6.4.2.2.
**Diverso:** `_key` chiama `_rsa_problem(n, e)` prima dei parametri e della misura: n o e pari, e = 1, n con un fattore
sotto 752, n primo (o pseudoprimo forte in base 2), n potenza, n oltre 8192 bit danno il motivo nuovo `rsa_key`, non
`weak_key`, in ogni giorno. Un e pari era `weak_key` (regola dell'esponente dispari di TS 119 312 6.2.2.1): ora è
`rsa_key`. **Scelte dichiarate:** Miller-Rabin con la sola base 2 al posto di basi casuali (l'errore cade solo dalla
parte del rifiuto; un esponenziale modulare per chiave: 0,07–0,08 s a 3072 bit, 0,17–0,19 s a 4096, 1,3–1,5 s a 8192), tetto di 8192 bit contro il
costo scelto da chi fa la chiave, risposta tenuta per 1024 moduli (mai per un modulo oltre 8192 bit né per un
esponente), `RSA_WORK` = 8192 per chiamata (ogni chiave RSA conta il cubo dei suoi bit diviso 1024, per eccesso: 16
chiavi da 8192 bit, 128 da 4096; un ottavo per i certificati di un token; la chiave RSA successiva è `not_read`; senza
il tetto 200 certificati da 8192 bit costavano 288 s). Un INTEGER senza lo zero in testa è letto senza segno, come lo
legge openssl, e le prove vengono prima. **Non giudicato:** le prove sono di plausibilità (SP 800-89: un avversario può
costruire una chiave che le passa); un modulo 757 o 1009 volte un primo, un primo di 64 bit per un primo, o due primi
di 1536 bit a meno di 1000 di distanza le passa, e openssl accetta la foglia firmata con l'esponente calcolato dai
fattori (misurato il 22/12). Il numero r stampato in SP 800-89 5.3.3 è il prodotto
dei primi dispari da 3 a 743 (131) e non a 751 come dice il testo: si seguono la prova e la nota («smaller than 752»,
«from 3 to 751»). **Secondo giro:** con `LOOSE` solo quando ogni motivo lasciato fuori è `weak_key`; ogni altro motivo
(`not_read`, `eddsa_point`, `rsa_key`) è la risposta.

## Lavoro delle chiavi EdDSA — `nucleo/openssl.py` regola 6 (0.9.1, 25/12/2026)

Origine: revisione automatica di sicurezza di cryptovalid-opencore al push del tag v0.33.0 (25/12), che copia la
0.9.0: il controllo di punto delle chiavi Ed25519 e Ed448 (0.9.0) è Python puro e non prendeva niente di `RSA_WORK`.
Misura: 1000 copie di un certificato Ed448 in un token di 268 KiB, 10,3 s; 4000, 48,4 s. **Diverso:** ogni chiave
Ed25519 prende 1 e ogni Ed448 4 dello stesso lavoro (`EDDSA_WORK`), dalla misura di oggi (1,4 e 9,3 ms) e da quella
della 0.9.0 (un'unità di `RSA_WORK` ≈ 2,8 ms); la chiave dopo è `not_read`. Gli stessi token: 3,2 e 3,1 s.
**Non fatto:** una cache delle chiavi già viste: con il tetto il tempo resta limitato anche per copie uguali.
**Nella stessa 0.9.1** (revisione NEMESIS di e07b057, 25/12): `_certificates` (regola 4) cercava l'END di ogni riga
BEGIN fino alla fine del file: 16000 righe BEGIN senza END (438 KiB) 35 s; ora un BEGIN dopo l'ultimo END dà subito la
risposta di prima (prova differenziale vecchio/nuovo su 300000 file, 0 differenze). `bell_beacon.verify_strand`: la
chiave RSA del record, verificata prima del pin, non aveva tetto ai bit (record di 1,3 MiB, 27 s); ora `MAX_RSA_BITS` =
8192, il valore di `RSA_MAX_BITS` della regola 6. Espressioni dello stesso tipo (BEGIN…END pigra senza guardia, tempo
quadratico misurato) sono in ap2-evidence-pack (`ap2_evidence.py` a 65bec8a, due: righe 1674 e 6285; la terza BEGIN…END
pigra, riga 2540, non ammette «-» fra BEGIN e END e resta lineare): si correggono lì alla copia della 0.9.1.

## Chiave RSA da sola, motivo dell'esponente, ora di una marca, tetti del lettore DER — `nucleo/openssl.py` (0.10.0, 26/12/2026)

**`rsa_key_problem`.** Origine: un lavoro che verifica RS256 sotto una JWK o una chiave PEM non ha un certificato da
dare a `path_key_problem`, e sotto un modulo primo chiunque firma. Nessuna regola nuova: il pezzo di `_key` che giudica (n, e) è ora
`_rsa_key`, chiamato da `_key` e dalla funzione pubblica. **Diverso:** un n o un e negativo (che da un certificato non
arriva: un INTEGER senza lo zero in testa è letto senza segno) è `not_read`.
**Motivo dell'esponente.** Un motivo nuovo avrebbe cambiato le risposte: ap2-evidence-pack e cryptovalid-opencore fanno il
secondo giro solo quando ogni motivo è `weak_key` (`SECOND_RUN`), e un motivo sconosciuto è la risposta. Cambia quindi solo
il messaggio, che comincia ancora con «its key is not admitted (» e contiene ancora `ADMITTED`.
**`token_time`.** Fonti: pq-scitt `src/pq_scitt/scitt/timestamp.py` (`_accuratezza`, `_tempo`, `_tstinfo`, a v0.4.0) e
omega-sigillo-strati `src/sigillo_strati/timestamp.py` (`_read`, 1997a58), stesso autore, Apache-2.0. **Uguale a
pq-scitt:** ordine e unicità di secondi, millis e micros, secondi sotto 2^31, «non dichiarata» diversa da zero nel
lettore. **Diverso da sigillo:** là le parti si accettavano in ogni ordine e ripetute, in forma non minima, con millis e
micros a 0, e il margine era in secondi interi; qui microsecondi esatti e solo la forma DER. Il tetto di un giorno di
sigillo è una sua scelta e resta là. **Diverso da pq-scitt:** numeri interi al posto di `Fraction` (una frazione di
genTime oltre la sesta cifra allarga l'intervallo di un microsecondo); `ordering` FALSE scritto per esteso e
un'estensione critica non sono giudicati qui.
**Tetti.** Misura prima della correzione (0.9.1): 37 volte la dimensione del token con elementi da 2 ottetti, 82 con un
identificatore di un arco per ottetto, tempo quadratico con un arco solo. A 64 KiB (il massimo di `omega-renewal/1`) il
picco era 2,2 MiB (5,2 con l'identificatore): lì il tetto non serve per la memoria; serve per i lavori che leggono token
più grandi e, a ogni misura, per il tempo dell'identificatore
(0,67 s a 64 KiB). **Non fatto:** un tetto alla dimensione del token, che è di chi lo legge.

## Evidence Record di RFC 4998 e marca controllata a passi — `nucleo/evidence_record.py`, `nucleo/rfc3161.py` (0.11.0, 29/12/2026)

**Origine.** Misura del 29/12/2026: dei 28 record DER che il progetto DSS della Commissione europea tiene come file di
prova, omega-evidence 0.18.0 ne leggeva 0, Bouncy Castle 1.87 26. `longterm.py` e `preservation.py` di omega-evidence
hanno formati JSON propri: restano, e non leggono i record di altri.
**`token_check`.** Fonte: omega-evidence `omega_evidence/_tsa_keyid.py` (a5770ec), che fa la stessa cosa solo per le marche
con il firmatario indicato da subjectKeyIdentifier. **Diverso:** vale per ogni marca; separa la firma falsa (`violated`)
dal controllo non fatto (`not_established`); legge anche signingCertificate (v1) e il campo `tsa`, che `ts -verify` guarda;
non cerca un secondo percorso fra due intermedi con lo stesso nome (`another_path` di là): la risposta è allora `path`, cioè
non stabilito, mai un falso valido. Come `ts -verify` (crypto/ess/ess_lib.c, OpenSSL 3.0.22 e 4.1.1), ogni certificato
che signingCertificate nomina dopo quello del firmatario deve essere del percorso: qui si prova togliendolo (senza di lui
non c'è percorso), dopo aver tolto i certificati non nominati con lo stesso soggetto. In più (RFC 5035 §3, `_limited`), se
i nomi sono più di uno ogni emittente che non è un'ancora deve essere nominato. `token_problem` è questa parte da sola, per
i lavori che verificano firma e percorso a modo loro (regola 10). **Più stretto di `ts -verify`:** genTime solo nella forma di RFC 3161 §2.4.2 su ogni OpenSSL;
un'estensione critica del TSTInfo, qualunque sia, non si legge (`ts -verify` la accetta). I membri del TSTInfo che
`cms -verify` non legge (policy, serialNumber, ordering, nonce, identificatore di un'estensione) devono essere DER, come
per `ts -verify`; in più un ordering di un ottetto 01 non si legge (`ts -verify` 3.0.22 lo accetta).
**Scelte dove il testo della RFC è aperto**, ognuna misurata sui 28 file: un primo elenco di un solo hash non si ri-hasha
(ri-hasharlo non corrisponde a nessuna delle marche di quei file); nel rinnovo dell'albero H(d) e H(catene) si uniscono come
sono (così in tutti i file che ne hanno uno) e si accetta anche l'ordine binario dell'errata 7411, dicendolo; un elenco non
ordinato si ordina (LKSG_4.ers ne ha uno).
**Non è una violazione** ciò che questo modulo non legge (non DER, versione diversa, oltre i tetti): la RFC non chiede il
DER al record intero, e i tetti sono nostri.
**Non fatto:** RFC 6283 (XML); gli attributi `aa-er-internal` ed `aa-er-external` di RFC 4998 (appendice A: il record dentro
una firma CMS); la revoca dei certificati delle marche.

## Chiave privata sulla riga di comando — `nucleo/arguments.py` (0.11.2, 01/01/2027)

Fonte: cryptovalid 0.35.1, commit 74a97ba, `verifier.py` (`_is_path`, `_in_folder`, `_is_key`, `_secrets`, `hide`, `Parser`).

Uguale: le forme (PEM, 43 cifre, gruppi, coppie, righe della stessa lunghezza), il percorso che c'è, la cartella che c'è, il
rifiuto prima di lavorare, l'esito mai toccato.

Cambiato:

1. **Niente stato del processo.** Là `_ARGV` e `_DECLARED` sono liste comuni riempite da un decoratore; qui la funzione riceve
   gli argomenti e i nomi delle opzioni pubbliche, e vale anche per un comando senza argparse. Il controllo è prima
   dell'analisi degli argomenti, non dopo.
2. **Un errore non si taglia, si sostituisce.** `hide` toglieva i pezzi dal messaggio; qui `repeats` dice se c'è un pezzo di 20
   caratteri e il messaggio diventa `KEY_AS_ARGUMENT`.
3. **`NOME=VALORE` si guarda a parti**, fino a tre (`--key=checkout=FILE`): ap2-evidence-pack dà così i suoi file. Chiude anche
   `CARTELLA/a.json=CHIAVE`, limite dichiarato in cryptovalid.
4. **Due forme in più**: l'elenco di 31 o più byte in decimale (il file di chiave di Solana) e il seme segreto di Stellar, di
   sole maiuscole.
5. **Gruppi di sole cifre 0-9 non sono una chiave**: erano rifiutati cinque numeri di dieci cifre dati come cinque argomenti
   (trovato dal confronto delle uscite normali di ap2-evidence-pack; 32 byte a caso senza una lettera: 1 volta su 10^13).
6. **Un valore pubblico con dentro un PEM è rifiutato**, uno con spazi e senza PEM no (là: rifiutato se ha spazi).
