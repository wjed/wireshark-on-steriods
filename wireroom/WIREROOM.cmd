@echo off
rem Double-click to start WIREROOM. SPDX-License-Identifier: GPL-2.0-or-later
title WIREROOM
cd /d "%~dp0"
where node >nul 2>nul || (echo WIREROOM needs Node.js 22 or later: https://nodejs.org & pause & exit /b 1)
node --no-warnings tools\start.mjs %*
if errorlevel 1 pause
