@echo off
rem cvault : commandes courtes pour CVault (Windows). Placer ce fichier a cote de compose.yaml.
rem Il ne fait que traduire vers "docker compose" ; tout s'execute dans les conteneurs.
setlocal
set "ICI=%~dp0"
set "ICI=%ICI:~0,-1%"
set "CMD=%~1"
if "%CMD%"=="" set "CMD=help"
rem arguments captures avant tout "shift"
set "ARG2=%~2"
set "CIBLE=%~f2"
set "NOM=%~nx2"
set "RESTE="
set "OPTS="
shift
:collecte
if "%~1"=="" goto aiguillage
set RESTE=%RESTE% %1
if defined DEJA set OPTS=%OPTS% %1
set "DEJA=1"
shift
goto collecte

:aiguillage
if /i "%CMD%"=="start"   goto start
if /i "%CMD%"=="stop"    goto stop
if /i "%CMD%"=="restart" goto restart
if /i "%CMD%"=="status"  goto status
if /i "%CMD%"=="update"  goto update
if /i "%CMD%"=="logs"    goto logs
if /i "%CMD%"=="clamav"  goto clamav
if /i "%CMD%"=="test"    goto test
if /i "%CMD%"=="preuve"  goto preuve
if /i "%CMD%"=="open"    goto ouvrir
if /i "%CMD%"=="scan"    goto scan
if /i "%CMD%"=="help"    goto aide
if /i "%CMD%"=="-h"      goto aide
if /i "%CMD%"=="--help"  goto aide
call :dc run --rm cvault %CMD% %RESTE%
goto :eof

:start
call :dc up -d %RESTE%
goto :eof
:stop
call :dc down
goto :eof
:restart
call :dc restart %RESTE%
goto :eof
:status
call :dc run --rm cvault status
goto :eof
:update
call :dc pull
if errorlevel 1 goto :eof
call :dc up -d
goto :eof
:logs
call :dc logs -f --tail 100 %RESTE%
goto :eof
:clamav
docker compose --project-directory "%ICI%" -f "%ICI%\compose.yaml" -f "%ICI%\compose.clamav.yaml" up -d
goto :eof
:test
call :dc run --rm tests
goto :eof
:preuve
call :dc run --rm tests preuve
goto :eof

:ouvrir
set "URL=http://127.0.0.1:8002"
if /i "%ARG2%"=="admin" set "URL=http://127.0.0.1:8001"
if /i "%ARG2%"=="demo"  set "URL=http://127.0.0.1:8000"
start "" "%URL%"
echo %URL%
goto :eof

:scan
if "%ARG2%"=="" goto scan_usage
if not exist "%CIBLE%" goto scan_introuvable
call :dc run --rm -v "%CIBLE%:/analyse/%NOM%:ro" cvault scan /analyse %OPTS%
goto :eof
:scan_usage
echo cvault scan DOSSIER_OU_FICHIER [options]
exit /b 1
:scan_introuvable
echo Introuvable : %ARG2%
exit /b 1

:aide
echo Commandes courtes :
echo   cvault start [service]   demarrer CVault (services : api, page, admin, demo)
echo   cvault stop              tout arreter
echo   cvault status            etat des services
echo   cvault open [page^|admin^|demo]   ouvrir une page dans le navigateur
echo   cvault scan CHEMIN       analyser un dossier ou un fichier (lecture seule)
echo   cvault update            telecharger la derniere version et redemarrer
echo   cvault logs [service]    journaux des services
echo   cvault clamav            demarrer avec l'antivirus ClamAV
echo   cvault test ^| preuve     tests automatiques ^| rapport de verification
echo   cvault COMMANDE          toute autre commande de l'outil (liste ci-dessous)
echo.
call :dc run --rm cvault --help
goto :eof

rem docker compose, toujours avec le compose.yaml de ce dossier (fonctionne depuis n'importe quel dossier)
:dc
docker compose --project-directory "%ICI%" -f "%ICI%\compose.yaml" %*
exit /b %errorlevel%
