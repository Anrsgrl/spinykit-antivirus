# What Spinykit Antivirus needs from the owner

Things the code can't do alone. Kept up to date while building; nothing here blocks the local app from working.

| # | Need | Why | Cost / effort |
|---|------|-----|---------------|
| 1 | Code-signing certificate (OV or EV) | Unsigned .exe gets a Windows SmartScreen "unknown publisher" warning; antivirus users won't trust it. EV also needed for #2. | ~$200–600 / year |
| 2 | Kernel minifilter driver + Microsoft attestation signing | True "block before the file opens" real-time protection like Norton/Kaspersky. Python can only watch folders after the fact. Needs a C driver, an EV cert and a Microsoft Partner Center account. | Big project, weeks |
| 3 | Microsoft Virus Initiative (MVI) membership / AV-TEST, AV-Comparatives certification | Lets Windows treat Spinykit as a registered antivirus (Security Center), and gives independent proof of detection rates. | Requires company + test fees |
| 4 | Download page on spinykit.com | Code is on GitHub (Anrsgrl/spinykit-antivirus). Still needed: a release build (`spinykit.exe` + `WebView2Loader.dll`, or an installer) and a download page on the site. | Your call |
| 5 | Free abuse.ch Auth-Key (optional) | Adds MalwareBazaar's live feed (newest samples, every 5 min) on top of the current lists. | Free, 2 min signup at auth.abuse.ch |
| 6 | Licence review before distributing | YARA Forge rules (mixed licences per rule set), ClamAV signatures (GPL), hash lists (MIT). Fine to download on the user's machine; check before bundling inside a paid/Pro build. | Reading time |
| 7 | A Mac to build/test the macOS version | The Rust engine is mostly portable, but the Windows parts (signature check, memory scan, autostart) need macOS equivalents, and it must be built and tested on a Mac. | Access to a Mac |
| 8 | Update server (signatures for users) | (a) ClamAV's CDN only serves its official tools and bans other clients, so run Cisco's `cvdupdate` on a small server (daily cron). (b) Compiling all rules (YARA Forge + ~400k converted ClamAV body/logical signatures) needs ~2.6 GB RAM and minutes; big AV vendors compile on their servers and ship the ready rule file. So the server should also compile `rules.yrx` + the ClamAV hash index once a day and serve them (e.g. `updates.spinykit.com`); the app then only downloads. Until then the app runs `cvd update` itself where cvdupdate is installed (`pip install cvdupdate`, this PC) and compiles locally; other PCs get YARA Forge + hash lists only. | Small VPS with 4 GB RAM (~$5–10/month) + bandwidth |
| 9 | Windows Security Center registration | To show up as "the" antivirus in Windows Security and switch off Defender automatically, Microsoft requires an ELAM driver + MVI membership (see #2, #3). Until then Spinykit runs next to Defender. | Comes with #2/#3 |
| 10 | Single-file .exe (optional) | Built with Rust's GNU toolchain (no admin needed), the app needs `WebView2Loader.dll` next to the exe. With Visual Studio Build Tools (MSVC, ~5 GB, admin install) it links statically into one file. An installer hides this anyway. | Free, admin install |
