# Home Assistant and phone alerts

AEROLITH talks to Home Assistant in both directions. Neither direction needs a plugin.

> **Tested with:** a simulated Home Assistant (an HTTP receiver that checks the paths, the bearer token and the
> JSON). It has **not** been tried against a real Home Assistant installation yet. If something differs, the
> **Send a test** button shows the exact answer Home Assistant gave.

## 1. AEROLITH → Home Assistant (alerts as events and notifications)

1. In Home Assistant open your profile → **Security** → **Long-lived access tokens** → create one.
2. In AEROLITH open **Network doctor → Alerts** and fill in:
   - **Home Assistant address**: for example `http://192.168.1.10:8123` (`https://` anywhere, plain `http://` only to an
     address on your own network).
   - **Home Assistant access token**: the token from step 1. It is stored on the server and never shown again.
   - **Home Assistant notification service** (optional): for example `notify.mobile_app_your_phone`.
3. Tick the events you want and press **Send a test**.

Every alert is sent as the event `aerolith_alert` (`POST /api/events/aerolith_alert`) with `kind`, `title`, `text`,
`server` and `ts`. If you set a notification service, the same alert is also sent as a notification
(`POST /api/services/notify/<service>`).

Use the event in an automation, for example to flash a light when DNS stops working:

```yaml
automation:
  - alias: "AEROLITH: DNS is down"
    trigger:
      - platform: event
        event_type: aerolith_alert
        event_data:
          kind: dns_down
    action:
      - service: light.turn_on
        target: { entity_id: light.hallway }
        data: { flash: long, color_name: red }
```

`kind` is one of `dns_down`, `dns_recovered`, `list_failed`, `new_device`, `anomaly`, `backup_failed`,
`weekly_report` (and `test` for the test button).

## 2. Home Assistant → AEROLITH (sensors and buttons)

Create an API token in AEROLITH (**Settings → Account and security → API tokens**). Use a **read** token for sensors and an **admin**
token only for buttons that change something. Tokens work without a login cookie.

```yaml
# configuration.yaml
sensor:
  - platform: rest
    name: AEROLITH blocked queries
    resource: http://192.168.1.2:8053/api/v1/dns/stats
    headers:
      Authorization: "Bearer !secret aerolith_read_token"
    value_template: "{{ value_json.blocked }}"
    scan_interval: 60

rest_command:
  pause_kids_internet:
    url: http://192.168.1.2:8053/api/v1/groups/kids/pause
    method: POST
    headers:
      Authorization: "Bearer !secret aerolith_admin_token"
      Content-Type: application/json
    payload: '{"minutes": 60}'
  resume_kids_internet:
    url: http://192.168.1.2:8053/api/v1/groups/kids/resume
    method: POST
    headers:
      Authorization: "Bearer !secret aerolith_admin_token"
```

Replace the address with your server's, and create the group `kids` first in **Devices → Groups**. If your web
interface uses HTTPS with AEROLITH's own certificate, point Home Assistant at the `https://` address and trust
that certificate, or use plain `http://` on the loopback-only setups.

Checked on a test server: a read token returns `/dns/stats` and is refused (403) when it tries to change
something; an admin token can create, pause and resume a group without any browser headers.

## 3. ntfy (push notifications to a phone with no account)

Install the ntfy app, subscribe to a topic with a hard-to-guess name, and put `https://ntfy.sh/<topic>` (or the
address of your own ntfy server) in **ntfy topic**. Anyone who knows the topic name can read it, so do not use
a guessable name; self-hosting ntfy avoids that.

## 4. Other channels

- **Telegram**: bot token + chat id.
- **Webhook**: the JSON body carries `title`, `text` and `content` (`content` is the field Discord-style hooks read;
  Slack-style hooks read `text`).
