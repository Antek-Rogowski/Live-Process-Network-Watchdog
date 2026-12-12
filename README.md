# Live Process & Network Watchdog

```
 __        __    _     _____   ____  _   _  ____    ___    ____
 \ \      / /   / \   |_   _| / ___|| | | ||  _ \  / _ \  / ___|
  \ \ /\ / /   / _ \    | |  | |    | |_| || | | || | | || |  _
   \ V  V /   / ___ \   | |  | |___ |  _  || |_| || |_| || |_| |
    \_/\_/   /_/   \_\  |_|   \____||_| |_||____/  \___/  \____|
```

Demon przeznaczony do działania na systemie operacyjnym Windows, który w **czasie rzeczywistym** obserwuje nowe procesy i ich połączenia sieciowe, wykrywa anomalie opisane w zewnętrznym pliku reguł i w **czasie krótszym niż 2 sekundy** wstrzymuje podejrzany proces (`NtSuspendProcess`). Następnie pokazuje **interaktywny toast** z przyciskami *Zezwól / Zamknij proces* i zapisuje **raport JSON z pełnym drzewem procesów**. Raporty można analizować w dashboardzie działającym w Dockerze.

![Dashboard](docs/dashboard.png)

## Co wykrywa

| Reguła | Typ | Co oznacza | MITRE |
|---|---|---|---|
| **R001** | `ProcessLineage` | `cmd.exe` / `powershell.exe` uruchomione przez **przeglądarkę** | T1059 |
| **R002** | `ProcessLineage` | `cmd.exe` / `powershell.exe` uruchomione przez **pakiet Office** | T1204.002, T1059 |
| **R003** | `UnresolvedConnection` | **świeży** proces łączy się z publicznym IP, którego **nie było w DNS** | T1071 |
| **R004** | `IoWriteSpike` | **nagły skok zapisów** na dysk u **świeżego** procesu (symulacja zachowania ransomware) | T1486 |

Reguły przechowywane są w [config/rules.json](config/rules.json) (schemat: [rules.schema.json](config/rules.schema.json)). Błędny plik nie zatrzymuje demona: zostają ostatnie poprawne reguły, a błąd zapisywany jest w logu.

## Architektura

```mermaid
flowchart LR
    subgraph host["Host Windows (Windows PowerShell 5.1)"]
        ETW["WMI / ETW<br/>Win32_ProcessStartTrace"] --> PM["ProcessMonitor<br/>(runspace)"]
        TCP["IP Helper<br/>GetExtendedTcpTable<br/>GetProcessIoCounters"] --> SM["Sampler<br/>(runspace)"]
        PM --> Q[("BlockingCollection<br/>ograniczona kolejka")]
        SM --> Q
        Q --> AN["Analyzer<br/>reguły, SUSPEND<br/>(ścieżka krytyczna)"]
        AN -->|incydent| RP["Reporter<br/>drzewo, SHA-256,<br/>JSON, toast"]
        RP --> TOAST["Toast<br/>Zezwól / Zamknij"]
        TOAST -->|"watchdog://allow"| PIPE["ActionServer<br/>named pipe"]
        PIPE --> AN
        SUP["Supervisor<br/>mutex, hot-reload reguł,<br/>restart workerów"] -.-> PM
        SUP -.-> SM
        SUP -.-> AN
        SUP -.-> RP
        SUP -.-> PIPE
    end
    RP -->|"reports/*.json"| DASH["Docker: dashboard<br/>nginx, tylko odczyt"]
```

* **Ścieżka krytyczna jest krótka.** Wykrycie → decyzja → `NtSuspendProcess` dzieje się w Analyzerze w milisekundach. Bardziej czasochłonne akcje (CIM, SHA-256, budowa drzewa, toast, zapis JSON) wykonuje osobny Reporter *po* wstrzymaniu procesu.
* **Zdarzenia na żywo, nie polling:** start procesu przychodzi z ETW (`Win32_ProcessStartTrace`). Sieć i I/O próbkowane są co 250 ms. To samo próbkowanie (jedno wywołanie `NtQuerySystemInformation`, różnice liczy kod C#) wykrywa też nowe procesy, więc działa jako siatka bezpieczeństwa dla zdarzeń ETW, które mogły się zgubić.
* **Przycisk w toaście → decyzja:** przyciski używają aktywacji protokołem `watchdog://allow/<id>/<nonce>`. Handler wysyła decyzję do demona nazwanym potokiem (ACL tylko dla bieżącego użytkownika, jednorazowy token na incydent).

## Szybki start

Wymagania: Windows 10/11, Windows PowerShell 5.1 (wbudowany), Docker Desktop (tylko dla dashboardu i testów).

```powershell
# 1) Demon (PowerShell jako ADMINISTRATOR). Domyślnie tryb Audit = tylko obserwacja.
powershell -ExecutionPolicy Bypass -File .\Watchdog.ps1 -Start -Foreground

# ...albo od razu z wstrzymywaniem procesów:
powershell -ExecutionPolicy Bypass -File .\Watchdog.ps1 -Start -Foreground -Mode Enforce

# 2) W drugim oknie: bezpieczny symulator zagrożeń (mierzy czas reakcji)
.\tools\Invoke-Simulation.ps1 -Scenario All

# 3) Dashboard w Dockerze  ->  http://localhost:8080
.\build.ps1 -Task Up          # albo: .\build.ps1 -Task Demo (z danymi demonstracyjnymi)
```

Przykładowy wynik symulatora (tryb `Enforce`, test na żywo):

```
  > Lineage  WSTRZYMANY po  210 ms od początku anomalii  [OK < 2000 ms]  (start procesu testowego: 310 ms | wg raportu demona: 176 ms)
  > Network  WSTRZYMANY po  807 ms od początku anomalii  [OK < 2000 ms]  (start procesu testowego: 2626 ms | wg raportu demona: 19 ms)
  > IoSpike  WSTRZYMANY po  948 ms od początku anomalii  [OK < 2000 ms]  (start procesu testowego: 2234 ms | wg raportu demona: 17 ms)
```

**Co dokładnie mierzymy.** Czas reakcji liczymy od *początku anomalii*, nie od uruchomienia procesu testowego: dla `Lineage` od utworzenia procesu potomnego, dla `Network` i `IoSpike` od znacznika, który proces testowy zapisuje tuż przed pierwszym połączeniem lub pętlą zapisów. Samo uruchomienie `powershell.exe` potrafi trwać 0,5–3 s (zimny start, antywirus) i nie jest opóźnieniem Watchdoga, dlatego symulator pokazuje je osobno jako „start procesu testowego”. Trzeci czas, „wg raportu demona”, to `reactionMs` z raportu JSON: od zaobserwowania anomalii do `NtSuspendProcess` (w testach **10–180 ms**).

Opóźnienie wynika z częstotliwości próbkowania: sieć i I/O sprawdzane są co 250 ms, a reguła I/O wymaga 2 kolejnych próbek. Dlatego `Network` i `IoSpike` reagują w ułamku sekundy, a nie w milisekundach jak `Lineage` przy zdarzeniu ETW.

Pozostałe polecenia:

| Polecenie | Działanie |
|---|---|
| `Watchdog.ps1 -Status` | stan demona, workerów i liczniki |
| `Watchdog.ps1 -Stop` | łagodne zatrzymanie (wznawia wstrzymane procesy) |
| `Watchdog.ps1 -Validate` | sprawdza `rules.json` i ustawienia, bez uruchamiania |
| `Watchdog.ps1 -Install [-StartNow]` | zadanie harmonogramu *przy logowaniu* (najwyższe uprawnienia) + integracja z toastami |
| `Watchdog.ps1 -Uninstall` | usuwa zadanie i wpisy w rejestrze |
| `Watchdog.ps1 -Start -AllowNonElevated` | tryb deweloperski bez administratora (bez ETW) |

## Raport JSON

Każdy incydent to `reports/<id>.json` (schemat: [report.schema.json](config/report.schema.json)) oraz wpis w `reports/index.json`, który czyta dashboard.

```jsonc
{
  "id": "20261210T200157Z-957e",
  "detection": { "ruleId": "R002", "severity": "Critical", "mitre": ["T1204.002", "T1059"],
                 "reason": "winword.exe uruchomił powershell.exe", "evidence": { "parentPath": "…" } },
  "response":  { "result": "Suspended", "reactionMs": 83.7, "sloMs": 2000, "sloMet": true },
  "decision":  { "state": "Allowed", "decidedAt": "…", "by": "toast" },   // Pending | Allowed | Terminated | Released
  "subject":   { "pid": 18256, "path": "…", "commandLine": "…", "user": "PC\\student", "sha256": "…" },
  "processTree": { "nodeCount": 9, "roots": [ { "pid": 11180, "name": "winword.exe", "children": [ … ] } ] }
}
```

Drzewo zaczyna się od najwyższego przodka podejrzanego procesu (z pominięciem procesów granicznych, takich jak `explorer.exe`) i obejmuje wszystkich potomków. Przodkowie, którzy już zakończyli pracę, są oznaczeni jako `exited`. Numery PID bywają używane ponownie, więc „rodzic”, który wystartował *później* niż dziecko, jest ignorowany.

![Szczegóły incydentu](docs/incident-details.png)

## Odporność i bezpieczeństwo

* **Procesy chronione** (`lsass`, `csrss`, `winlogon`, `explorer`, …) nigdy nie są wstrzymywane. Ochrona działa tylko dla plików z katalogu Windows, więc podróbka `lsass.exe` z `%TEMP%` chroniona *nie jest*. Chroniony jest też sam demon i jego przodkowie.
* **Tożsamość procesu to (PID, czas startu)**, dzięki czemu opóźniona decyzja z toastu nie trafi w inny proces o tym samym PID.
* **Martwy Watchdog nie zamraża systemu:** przy zatrzymaniu demon wznawia wszystkie oczekujące procesy, a ich listę trzyma w `state/pending.json`, więc po awarii następny start też je wznowi.
* **Limiter burzy:** po przekroczeniu `stormLimit` (domyślnie 10 wstrzymań/min) demon sam przechodzi w tryb `Audit` na 120 s i zgłasza alarm, po czym wraca do skonfigurowanego trybu. Chroni to przed DoS przez zalew „podejrzanych” procesów albo błędną regułą.
* **Cooldown i allowlista:** ten sam (reguła, PID) nie generuje lawiny alertów, a „Zezwól” dodaje wyjątek na `allowlistTtlMinutes` (klucz: reguła + ścieżka rodzica + ścieżka procesu).
* **Brak odpowiedzi na toast = proces zostaje wstrzymany** (bezpieczniej niż wznowić).
* **Przeciążenie:** kolejki są ograniczone, nadmiar zdarzeń jest odrzucany i liczony (`*.Dropped`), pamięć nie rośnie bez końca. Worker, który padnie, jest restartowany z rosnącym opóźnieniem.
* **Jedna instancja** (mutex), atomowy zapis raportów, rotacja logów, retencja raportów (`maxReports`, `maxAgeDays`).
* **Wzorce reguł** to wildcardy (`-like`), nie regexy, więc nie ma ReDoS. Plik reguł jest walidowany przy wczytaniu.
* **Dashboard:** kontener bez roota, system plików tylko do odczytu, `cap_drop: ALL`, limity zasobów, CSP bez `unsafe-inline`, wszystkie dane wstawiane jako tekst (nie `innerHTML`), dostępny tylko z `127.0.0.1`, katalog `reports/` zamontowany `:ro`.

## Wydajność

* Jedno próbkowanie systemu (`NtQuerySystemInformation`) trwa ok. 3–5 ms i zwraca naraz nowe procesy, zakończone procesy oraz tempo zapisów. Różnice między próbkami liczy kod C#, więc PowerShell dostaje tylko garstkę wyników (to obniżyło zużycie CPU w spoczynku z ok. 50% do **ok. 5% jednego rdzenia**).
* Ciężkie operacje (CIM, SHA-256, drzewo procesów, toast, zapis JSON) wykonuje osobny wątek *po* wstrzymaniu procesu.
* Zajętość wątków widać w `Watchdog.ps1 -Status` (liczniki `*.BusyMs`).

## Ograniczenia

* **DNS jest sprawdzany na poziomie adresu IP**, nie procesu. Aplikacje z własnym resolverem (Chromium/Electron, DoH) omijają systemowy cache DNS, dlatego R003 dotyczy tylko procesów młodszych niż `maxProcessAgeSeconds` i ma listę wyjątków `@NetExempt`.
* **Reguła I/O (R004) jest heurystyką.** Progi (`minWriteOpsPerSec`, `maxProcessAgeSeconds`, lista `@IoExempt`) dobiera się do środowiska: programy intensywnie piszące po dysku (kompilatory, Docker, instalatory) potrafią je przekroczyć, dlatego domyślnie reguła dotyczy tylko procesów młodszych niż 10 minut i ma listę wyjątków. Zaczynaj od trybu `Audit`.
* **Czas reakcji reguły I/O** obejmuje `consecutiveSamples` próbek (domyślnie 2 × 250 ms). Po starcie demon przez `ioLearningSeconds` tylko uczy się bazowego poziomu zapisów.
* `NtSuspendProcess` jest nieudokumentowanym (choć od lat stabilnym) API. Procesy chronione (PPL) zwrócą odmowę dostępu, co trafia do raportu jako `AccessDenied`.
* Ślad ETW wymaga administratora. Bez niego (`-AllowNonElevated`) nowe procesy wykrywa tylko próbkowanie (co 250 ms), a zasięg ogranicza się do procesów bieżącego użytkownika.

## Testy

```powershell
.\build.ps1 -Task Test          # Docker: PSScriptAnalyzer + 134 testy Pester 5 (Linux, pwsh 7)
.\build.ps1 -Task TestLocal     # bez Dockera (potrzebny pwsh 7 + Pester 5)
.\build.ps1 -Task Integration   # NA ŻYWO na Windows: prawdziwy demon + symulator (najlepiej jako administrator)
```

Logika decyzyjna (reguły, klasyfikator IP, baza I/O, drzewo procesów, raporty, limiter, allowlista, ścieżka reakcji) jest oddzielona od API Windows, więc testuje się ją w kontenerze Linux i na Windows PowerShell 5.1. Część zależną od systemu (WMI, P/Invoke, toasty, runspace'y) sprawdza test integracyjny i symulator.

## Struktura

```
Watchdog.ps1                 punkt wejścia (Start/Stop/Status/Install/Validate)
build.ps1                    zadania: Test, Up, Down, Demo, Integration, Lint…
config/                      rules.json, watchdog.settings.json + schematy JSON
src/native/WatchdogNative.cs P/Invoke: NtSuspendProcess, tablica TCP, liczniki I/O (C# 5, Add-Type)
src/Watchdog/Private/Core    czysta logika: reguły, IP, baza I/O, drzewo, raport, bezpieczeństwo
src/Watchdog/Private/Platform  Windows: monitory, runspace'y, toast, potok, nadzorca
src/Watchdog/Private/Ui      baner ASCII, kolorowa konsola, logi
tools/Invoke-Simulation.ps1  bezpieczne scenariusze testowe
dashboard/                   statyczny dashboard (HTML/CSS/JS) + nginx + Dockerfile
docker/                      obraz testowy (pwsh + Pester + PSScriptAnalyzer)
tests/                       Pester 5 (+ tests/Integration na żywo)
```

## Konfiguracja (wybrane klucze `watchdog.settings.json`)

| Klucz | Domyślnie | Znaczenie |
|---|---|---|
| `mode` | `Audit` | `Audit` = tylko zgłaszaj, `Enforce` = wstrzymuj |
| `sloMs` | `2000` | cel czasu reakcji (`sloMet` w raporcie) |
| `samplingIntervalMs` | `250` | okres próbkowania sieci, I/O i nowych procesów |
| `ioLearningSeconds` | `15` | okres nauki bazy I/O po starcie |
| `cooldownSeconds` | `60` | tłumienie powtórzeń (reguła, PID) |
| `allowlistTtlMinutes` | `480` | jak długo obowiązuje „Zezwól” |
| `stormLimit` | `10` / `60 s` / `120 s` | limiter burzy: próg wstrzymań, okno, czas w trybie `Audit` |
| `retention` | `500` / `30 d` | ile raportów i jak długo je trzymać |
