@echo off
rem Start the graphical front end of OriginTrace (a local page in a browser window).
rem Needs Python 3.10 or later with the packages of requirements.txt.
rem "py -3" and "python" can be two different Python installations on one computer, and packages installed
rem with "python -m pip" are then not seen by "py -3". The first of the two that can load the packages is used
rem (3.5: a front end started with the other one would read no event log), and the window says which one it
rem is.
rem Each is started with CALL: a "python" that is itself a batch file (a pyenv-win shim) would otherwise end this
rem file at the first probe, and the front end would never start.
cd /d "%~dp0"
set "OT_PY="
for %%P in ("py -3" "python") do if not defined OT_PY (
    call %%~P -c "import pytsk3, regipy, LnkParse3; from evtx import PyEvtxParser" >nul 2>nul && set "OT_PY=%%~P"
)
for %%P in ("py -3" "python") do if not defined OT_PY (
    call %%~P -c "import pytsk3" >nul 2>nul && set "OT_PY=%%~P"
)
if not defined OT_PY (
    where py >nul 2>nul && set "OT_PY=py -3"
)
if not defined OT_PY set "OT_PY=python"
echo Python used: %OT_PY%
rem No CALL here: CALL would expand the percent signs of the arguments a second time (an image path with %20 in it)
rem and double the carets in them; the probes above carry no text of the examiner (second review of 3.5).
%OT_PY% origintrace_gui.py %*
if errorlevel 1 pause
