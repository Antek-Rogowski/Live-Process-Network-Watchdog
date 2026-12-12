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
| **R004** | `IoWriteSpike` | **nagły skok zapisów** na dysk (symulacja zachowania ransomware) | T1486 |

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
* **Zdarzenia na żywo, nie polling:** start procesu przychodzi z ETW (`Win32_ProcessStartTrace`). Sieć i I/O próbkowane są co 500 ms. Dodatkowo co 5 s „reconcile” porównuje migawkę procesów z cache i wyłapuje to, co ETW mogło zgubić.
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
  > Lineage  WSTRZYMANY po  484 ms  [OK < 2000 ms]
  > Network  WSTRZYMANY po  854 ms  [OK < 2000 ms]
  > IoSpike  WSTRZYMANY po 1470 ms  [OK < 2000 ms]
```

Wartości to czas „od uruchomienia procesu do jego wstrzymania” (z uruchamianiem PowerShella włącznie). Czas samego demona (od zaobserwowania anomalii do `NtSuspendProcess`) zapisywany jest w raporcie jako `reactionMs` i wynosił w testach **17–100 ms**.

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
* **Limiter burzy:** po przekroczeniu `stormLimit` (domyślnie 5 wstrzymań/min) demon sam przechodzi w tryb `Audit` i zgłasza alarm. Chroni to przed DoS przez zalew „podejrzanych” procesów albo błędną regułą.
* **Cooldown i allowlista:** ten sam (reguła, PID) nie generuje lawiny alertów, a „Zezwól” dodaje wyjątek na `allowlistTtlMinutes` (klucz: reguła + ścieżka rodzica + ścieżka procesu).
* **Brak odpowiedzi na toast = proces zostaje wstrzymany** (bezpieczniej niż wznowić).
* **Przeciążenie:** kolejki są ograniczone, nadmiar zdarzeń jest odrzucany i liczony (`*.Dropped`), pamięć nie rośnie bez końca. Worker, który padnie, jest restartowany z rosnącym opóźnieniem.
* **Jedna instancja** (mutex), atomowy zapis raportów, rotacja logów, retencja raportów (`maxReports`, `maxAgeDays`).
* **Wzorce reguł** to wildcardy (`-like`), nie regexy, więc nie ma ReDoS. Plik reguł jest walidowany przy wczytaniu.
* **Dashboard:** kontener bez roota, system plików tylko do odczytu, `cap_drop: ALL`, limity zasobów, CSP bez `unsafe-inline`, wszystkie dane wstawiane jako tekst (nie `innerHTML`), dostępny tylko z `127.0.0.1`, katalog `reports/` zamontowany `:ro`.

## Ograniczenia

* **DNS jest sprawdzany na poziomie adresu IP**, nie procesu. Aplikacje z własnym resolverem (Chromium/Electron, DoH) omijają systemowy cache DNS, dlatego R003 dotyczy tylko procesów młodszych niż `maxProcessAgeSeconds` i ma listę wyjątków `@NetExempt`.
* **Czas reakcji reguły I/O** obejmuje `consecutiveSamples` próbek (domyślnie 2 × 500 ms). Po starcie demon przez `ioLearningSeconds` tylko uczy się bazowego poziomu zapisów.
* `NtSuspendProcess` jest nieudokumentowanym (choć od lat stabilnym) API. Procesy chronione (PPL) zwrócą odmowę dostępu, co trafia do raportu jako `AccessDenied`.
* Ślad ETW wymaga administratora. Bez niego (`-AllowNonElevated`) nowe procesy wykrywa tylko „reconcile” (co ~0,5 s), a zasięg ogranicza się do procesów bieżącego użytkownika.

## Testy

```powershell
.\build.ps1 -Task Test          # Docker: PSScriptAnalyzer + 128 testów Pester 5 (Linux, pwsh 7)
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
| `samplingIntervalMs` | `500` | okres próbkowania sieci i I/O |
| `ioLearningSeconds` | `15` | okres nauki bazy I/O po starcie |
| `cooldownSeconds` | `60` | tłumienie powtórzeń (reguła, PID) |
| `allowlistTtlMinutes` | `480` | jak długo obowiązuje „Zezwól” |
| `stormLimit` | `5` / `60 s` | limiter burzy wstrzymań |
| `retention` | `500` / `30 d` | ile raportów i jak długo je trzymać |
