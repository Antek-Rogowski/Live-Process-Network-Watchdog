@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Warstwa Ui celowo pisze kolorowy tekst bezpośrednio na konsolę.
        'PSAvoidUsingWriteHost',
        # Wewnętrzne funkcje prywatne nie zmieniają stanu systemu w sensie ShouldProcess.
        'PSUseShouldProcessForStateChangingFunctions',
        # Pliki mają BOM (wymagane przez PS 5.1) - reguła BOM dotyczy tylko znaków spoza ASCII.
        'PSUseBOMForUnicodeEncodedFile',
        # Nazwy typu Import-WatchdogRules / Get-DefaultSettings są naturalne (zbiór reguł, zbiór ustawień).
        'PSUseSingularNouns'
    )
}
