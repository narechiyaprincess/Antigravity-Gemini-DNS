# Attribution and Packaging

AGDNS is distributed under the MIT License ([LICENSE](../LICENSE)). The canonical repository is https://github.com/narechiyaprincess/Antigravity-Gemini-DNS.

The native UI embeds the application icon (`src/app/app.ico`), three local service symbol assets (`src/app/Assets/Antigravity.png`, `src/app/Assets/AntigravityIDE.png`, `src/app/Assets/Gemini.png`), and locally painted vector artwork. It does not download artwork at runtime. The AGDNS brand is independent of Google. Google, Gemini, Antigravity, and browser names and marks identify the selected services; this application is not affiliated with or endorsed by their owners. Installed browser icons are read locally from the user's browser binaries at runtime and are not distributed in the package.

The standalone portable executable bundles the Microsoft .NET Windows Desktop runtime supplied by the .NET SDK publishing toolchain (no third-party NuGet dependencies) and the embedded **AGDNS Sans** typeface family (`src/app/Assets/Fonts/AGDNSSans-*.ttf`, built reproducibly by `tools/Build-AgdnsSans.py` from the official SIL Open Font License 1.1 Google Sans sources at https://github.com/google/fonts/tree/main/ofl/googlesans). Applicable license and third-party notice files are distributed in `docs/licenses/`:
- `docs/licenses/AGDNS-SANS-OFL.txt` (SIL Open Font License 1.1 — Google Sans base)
- `docs/licenses/DOTNET-LICENSE.txt` (https://github.com/dotnet/runtime/blob/main/LICENSE.TXT)
- `docs/licenses/DOTNET-THIRD-PARTY-NOTICES.txt` (https://github.com/dotnet/runtime/blob/main/THIRD-PARTY-NOTICES.TXT)
- `docs/licenses/WINDOWS-DESKTOP-LICENSE.txt`
- `docs/licenses/WINDOWS-DESKTOP-THIRD-PARTY-NOTICES.txt`

The source archive contains the buildable source code, embedded PowerShell engine scripts, DNS provider catalog, automated offline tests, build/packaging scripts, application assets, public documentation, and license notices. It excludes local state, logs, signing material, build caches, and prebuilt binaries.
