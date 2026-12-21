# AEROLITH for Android

A phone app for the server you already run. It opens the full admin panel (every screen, in English or
Spanish) in a locked-down window, remembers your server, and can tell you when something happens even
when the panel is closed.

It is not a second product: it talks to your own AEROLITH server over your own network. Nothing goes to
any cloud, and the app has no accounts, analytics or ads.

## Install

0. *Easiest:* open **Settings → Phone app (Android)** in the panel (server 0.1.11 or newer) on the phone and tap Download.
1. Or download [`aerolith-android-0.1.0.apk`](https://github.com/DXZ-dev/aerolith/releases/download/android-v0.1.0/aerolith-android-0.1.0.apk) and [`SHA256SUMS-android`](https://github.com/DXZ-dev/aerolith/releases/download/android-v0.1.0/SHA256SUMS-android) directly, or pick another version on the
   [Releases](https://github.com/DXZ-dev/aerolith/releases?q=android) page (releases named *AEROLITH Android*).
2. Check it: `sha256sum -c SHA256SUMS-android` (Linux/macOS) or `Get-FileHash` (Windows).
3. Open the file on the phone and allow "install unknown apps" for the app you opened it with.
4. Updates install over the old version because every release is signed with the same key.

Needs Android 10 or newer.

## Connect

1. Open the app and enter your server as `host:port`, for example `192.168.1.10:8053`.
2. Tap **Check and trust server**. If the server uses its own certificate (the default), the app shows its
   SHA-256 fingerprint. Trust it only on your own network. From then on the app accepts that exact
   certificate and refuses the connection if it ever changes (a changed certificate shows a red banner instead
   of loading).
3. **Save and open**, then log in with the administrator password. The panel keeps you signed in.

The connection is always HTTPS. The app refuses plain `http://`.

## Notifications (optional)

Tick *Notify me…* and paste a **read-only API token** (Settings → Account and security → API tokens in the
panel). Every ~15 minutes (Android's minimum for background work) the app asks the server with that token:

| You get a notification when… | How it is decided |
|---|---|
| A new device appears | The device list is compared with what the app saw before. The first check only learns, so it never announces your whole network. |
| Devices are waiting for approval | The quarantine list changed and is not empty. |
| The server stops answering | Two failed checks in a row **while the phone is on Wi-Fi**. Away from home the LAN server is simply out of reach, so nothing is reported. |
| The server answers again | After an "is not answering" notice. |
| The token is rejected | Notifications pause until you enter a new token. |

The token can only read. It cannot change anything, so a lost phone cannot be used to change your network;
delete the token in the panel to cut it off. The panel session is a separate login you can end with *Log out*.

Android may delay background checks to save battery, so these are not instant. For instant alerts use the
Telegram, ntfy or Home Assistant channels in *Network doctor → Alerts*.

## Downloads

The monthly report and encrypted backups are saved to the phone's **Downloads** folder.

## Build it yourself

Requirements: JDK 17 and the Android SDK (platform 35).

```
cd apps/android
./gradlew assembleDebug          # app/build/outputs/apk/debug/app-debug.apk
```

A release build is signed with a key you provide; none is stored in the repository:

```
export AEROLITH_KEYSTORE=/path/to/release.jks
export AEROLITH_KEYSTORE_PASSWORD=...
export AEROLITH_KEY_ALIAS=aerolith
./gradlew assembleRelease
```

## What it does not do

- It is a window onto the panel plus notifications, not a separate native interface.
- No push notifications from the cloud (that would need an outside service): checks run on the phone.
- Android only; no iPhone app yet.
- It reaches the server the way the phone can reach it. Away from home you need a VPN to your network.
