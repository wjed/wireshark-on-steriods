// Builds Wiretrail.exe. Needs Visual Studio 2022 with C++, and Microsoft's WebView2 package unpacked in
// desktop/webview2 or in the folder named by WEBVIEW2_DIR (nuget.org, Microsoft.Web.WebView2).
// SPDX-License-Identifier: GPL-2.0-or-later
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), ".."), src = path.join(root, "desktop"), read = (f) => JSON.parse(fs.readFileSync(path.join(root, f), "utf8"));
const name = read("brand/brand.json").name, version = read("package.json").version;
const kit = [process.env.WEBVIEW2_DIR, path.join(src, "webview2")].find((d) => d && fs.existsSync(path.join(d, "build", "native", "include", "WebView2.h")));
if (!kit) { console.error("Microsoft's WebView2 package was not found. Download Microsoft.Web.WebView2 from nuget.org, unpack it (it is a zip file), and set WEBVIEW2_DIR to its folder."); process.exit(1); }
const vs = spawnSync(path.join(process.env["ProgramFiles(x86)"] ?? "", "Microsoft Visual Studio", "Installer", "vswhere.exe"), ["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"], { encoding: "utf8" }).stdout?.trim();
if (!vs) { console.error("Visual Studio with C++ was not found."); process.exit(1); }
const work = fs.mkdtempSync(path.join(os.tmpdir(), "wiretrail-exe-")), n = path.join(kit, "build", "native"), numbers = [...version.split("."), "0", "0"].slice(0, 4).join(",");
fs.writeFileSync(path.join(work, "app.h"), `#define APP_NAME ${JSON.stringify(name)}\n#define APP_VERSION ${JSON.stringify(version)}\n#define APP_VERSION_NUMBERS ${numbers}\n`);
fs.writeFileSync(path.join(work, "app.rc"), `#include "app.h"\n${fs.readFileSync(path.join(src, "wiretrail.rc"), "utf8")}`);
const out = path.join(root, `${name}.exe`);
fs.writeFileSync(path.join(work, "build.cmd"), `@echo off\r\nset MSYSTEM=\r\ncall "${vs}\\VC\\Auxiliary\\Build\\vcvars64.bat" >nul 2>nul\r\ncd /d "${work}"\r\nrc /nologo /i "${src}" app.rc || exit /b 1\r\ncl /nologo /std:c++20 /EHsc /O2 /MT /W3 /DUNICODE /D_UNICODE /FI"${work}\\app.h" /I"${n}\\include" "${src}\\main.cpp" app.res /Fe:"${out}" /link /SUBSYSTEM:WINDOWS /MANIFEST:NO "${n}\\x64\\WebView2LoaderStatic.lib" user32.lib gdi32.lib shell32.lib ole32.lib advapi32.lib dwmapi.lib ws2_32.lib version.lib\r\n`);
const r = spawnSync("cmd", ["/c", path.join(work, "build.cmd")], { stdio: "inherit" });
fs.rmSync(work, { recursive: true, force: true });
if (r.status) process.exit(1);
console.log(out);
