@echo off
REM Script de compilation pour UdpReflectorCheck
REM Auteur: Ayi NEDJIMI

echo Compilation de UdpReflectorCheck...

cl.exe /EHsc /std:c++17 /DUNICODE /D_UNICODE UdpReflectorCheck.cpp ^
/Fe:UdpReflectorCheck.exe /link user32.lib comctl32.lib ws2_32.lib

if %ERRORLEVEL% EQU 0 (
    echo.
    echo Compilation reussie!
    echo Executable: UdpReflectorCheck.exe
    echo.
    echo AVERTISSEMENT: Utilisez cet outil uniquement sur vos propres reseaux!
) else (
    echo.
    echo Erreur de compilation!
)

pause
