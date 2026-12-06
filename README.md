# ApiSpy

Windows PC tool to see every API request/response (URL, headers, body, JSON) of any app or website on your own PC.

## Build the exe (GitHub Actions)
1. Create a new GitHub repo and upload this whole folder (keep `.github/workflows/build.yml`).
2. Open the **Actions** tab, run **Build ApiSpy exe** (it also runs on every push).
3. Download the artifact **ApiSpy-exe** -> `ApiSpy.exe`.

## Use
1. Run `ApiSpy.exe` (Windows asks for Administrator - needed for per-app capture).
2. Click **Install HTTPS cert** once (so HTTPS can be read).
3. Choose a mode:
   - **Target apps**: pick one or more running programs. Works even if the app ignores the system proxy.
   - **All / Websites**: sets the Windows system proxy; browsers and most apps are captured. It is restored when you press Stop.
4. Press **Start capture**, then use the app/open the website. Requests appear live.
5. Click a request: Overview / Request / Response / cURL. Filter by text, **API only**, errors, or app. **Export HAR** saves everything.

## Built-in (nothing to download)
Everything is inside `ApiSpy.exe`: proxy engine, per-app capture driver, UI (no internet/CDN needed), HTTPS certificate (installed automatically on first Start using Windows' own `certutil`), Replay (edit & resend a request), Code export (cURL / Python / JS fetch), Save/Load session, HAR export. The window opens with Microsoft Edge (already in Windows 10/11); if missing, your default browser is used.

## Run from source (testing)
`pip install -r requirements.txt` then `python apispy.py` (add `--no-ui` to only print the URL).
Preview without capturing: open `ui/index.html?demo=1` in a browser.

## Limits
- Apps with **certificate pinning** (many banking apps, some games, Telegram/Discord desktop clients) refuse the mitm certificate, so HTTPS content cannot be decrypted. Only the connection error is shown.
- Non-HTTP traffic (raw TCP/UDP game protocols) is not decoded.
- In per-app mode the "App" column shows the app only when exactly one app is selected; in System mode it is looked up by process.
- Use only on your own PC and on apps/sites you are allowed to test. Do not capture other people's traffic.
