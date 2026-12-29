@echo off
cd /d "%~dp0"
echo Paste with right-click, then press Enter.
set /p ID=Client ID: 
set /p SECRET=Client secret: 
>.env echo GOOGLE_CLIENT_ID=%ID%
>>.env echo GOOGLE_CLIENT_SECRET=%SECRET%
echo Saved. Close the app window if open, then run START.bat.
pause
