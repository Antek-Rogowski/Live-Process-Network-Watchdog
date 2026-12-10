# Środowisko testowe: PowerShell 7 na Linuksie + Pester 5 + PSScriptAnalyzer.
# Testuje przenośną logikę (src/Watchdog/Private/Core i Ui); części zależne od Windows
# (WMI, P/Invoke, toasty) sprawdza się na hoście: build.ps1 -Task Integration.
FROM mcr.microsoft.com/powershell:7.4-ubuntu-22.04

SHELL ["pwsh", "-NoProfile", "-Command", "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue';"]

RUN Set-PSRepository -Name PSGallery -InstallationPolicy Trusted; \
    Install-Module -Name Pester -RequiredVersion 5.7.1 -Scope AllUsers -Force; \
    Install-Module -Name PSScriptAnalyzer -RequiredVersion 1.23.0 -Scope AllUsers -Force

RUN useradd --create-home --shell /bin/bash tester
WORKDIR /work
COPY --chown=tester:tester . /work
RUN mkdir -p /work/TestResults && chown tester:tester /work/TestResults
USER tester

ENTRYPOINT ["pwsh", "-NoProfile", "-File", "/work/docker/run-tests.ps1"]
