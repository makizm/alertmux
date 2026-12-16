# Microsoft 365 setup (Entra ID app + Graph `Mail.Send`)

The relay delivers through Microsoft Graph `POST /users/{sender}/sendMail` using the OAuth2
client-credentials flow (app-only). The mailboxes don't need SMTP AUTH or any per-user password.

## 1. Pick your cloud

| Tenant type | Admin portal | Cloud setting in the relay |
|---|---|---|
| Commercial | https://entra.microsoft.com | Commercial / GCC |
| GCC (moderate) | https://entra.microsoft.com | Commercial / GCC |
| GCC High | https://entra.microsoft.us (or portal.azure.us) | US Government GCC High |
| DoD | https://entra.microsoft.us (or portal.azure.us) | US Government DoD |
| China (21Vianet) | https://portal.azure.cn | China (21Vianet) |

The relay uses the following endpoints for each setting:

| Setting | Token endpoint | Graph |
|---|---|---|
| Commercial / GCC | `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` | `https://graph.microsoft.com` |
| GCC High | `https://login.microsoftonline.us/{tenant}/oauth2/v2.0/token` | `https://graph.microsoft.us` |
| DoD | `https://login.microsoftonline.us/{tenant}/oauth2/v2.0/token` | `https://dod-graph.microsoft.us` |
| China | `https://login.chinacloudapi.cn/{tenant}/oauth2/v2.0/token` | `https://microsoftgraph.chinacloudapi.cn` |

“Custom endpoints” lets you enter any authority and Graph URL. Use it for sovereign clouds not listed
here, or for a local mock (`go run ./cmd/mockupstream`).

## 2. Register the app

1. **Entra ID › App registrations › New registration**. Name it e.g. `Alertmux`, single tenant, no redirect URI.
2. Copy the **Application (client) ID** and **Directory (tenant) ID**.
3. Add the Graph `Mail.Send` **application** permission. The app's menu has **API permissions**, not
   “Application permissions”; that choice appears partway through adding the permission:
   1. Open the app under **App registrations** (not *Enterprise applications*) › **API permissions**.
   2. Click **+ Add a permission** › **Microsoft Graph** (the large tile under *Microsoft APIs*).
   3. Choose **Application permissions** (not *Delegated permissions*).
   4. Search `Mail.Send`, expand **Mail**, tick **Mail.Send**, click **Add permissions**.
   5. Click **Grant admin consent for <tenant>**. If it's greyed out, a Global Administrator or
      Privileged Role Administrator has to do it.

   The list should then show `Mail.Send`, Type **Application**, with a green check under Status.
   - Optional: `User.Read.All` (application). It's only used by the destination “Test” button to confirm a mailbox exists.

   > **Not the same as SMTP OAuth.** Microsoft's guide *Authenticate an IMAP, POP or SMTP connection using
   > OAuth* (used by Postfix/sasl-xoauth2 relays) grants **Office 365 Exchange Online › `SMTP.SendAsApp`**
   > and mailbox `FullAccess`. Those do **not** allow Graph `sendMail`. An app set up only that way gets a
   > token, but every send fails with `ErrorAccessDenied`. Add Graph `Mail.Send` as above, or the Exchange
   > role assignment in step 3. The SMTP permissions can stay if another relay still uses them.
4. **Certificates & secrets**, choose one:
   - **Client secret.** Copy the value (not the ID). Remember that it expires.
   - **Certificate.** Recommended, and often required by Gov tenant policy. Generate one:
     ```bash
     openssl req -x509 -newkey rsa:2048 -nodes -days 730 -subj "/CN=alertmux" \
       -keyout relay-key.pem -out relay-cert.pem
     ```
     Upload `relay-cert.pem` to the app registration. Paste both `relay-cert.pem` and `relay-key.pem`
     into the relay's destination form.

## 3. Restrict which mailboxes the app can send as (strongly recommended)

`Mail.Send` (application) lets the app send as **any** mailbox in the tenant. Limit it with
**RBAC for Applications** in Exchange Online. It replaces the older Application Access Policies.

```powershell
Connect-ExchangeOnline   # GCC High: -ExchangeEnvironmentName O365USGovGCCHigh ; DoD: O365USGovDoD

# A mail-enabled security group holding the mailboxes the relay may send as
New-DistributionGroup -Name "Alertmux Senders" -Type Security -Members scanner@contoso.com,noreply@contoso.com

# Service principal pointer for the app (AppId = client ID, ObjectId = the Enterprise application's object ID)
New-ServicePrincipal -AppId <client-id> -ObjectId <enterprise-app-object-id> -DisplayName "Alertmux"

New-ManagementScope -Name "Alertmux Senders" -RecipientRestrictionFilter "MemberOfGroup -eq '<group DN>'"
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.Send" -CustomResourceScope "Alertmux Senders"
```

With RBAC for Applications in place, you can remove the tenant-wide `Mail.Send` Graph permission
from the app registration. The Exchange role assignment grants it for the scoped mailboxes only.

## 4. Configure the relay

**Destinations & routing › Add Microsoft 365**: pick the cloud, enter the tenant ID, client ID and secret
(or certificate + key), then save and click **Test**. The dialog has two separate tests:

- **Check access** signs in and gets a Graph token (and, if you enter a mailbox, looks it up; that needs
  `User.Read.All`). It sends nothing, so it does not prove the app may send mail.
- **Send a test message** sends a real email from the **From** mailbox (or the destination's *Send as
  mailbox*, if set) to the **To** address. This is the end-to-end check for `Mail.Send` and the Exchange
  RBAC scope.

## How messages are sent

- The relay sends the original MIME message (base64) to `sendMail`, so attachments, HTML and headers stay
  intact. A copy is saved to the sender's *Sent Items*.
- **Sender.** The message is sent from the mailbox in MAIL FROM, or from the fixed sender (Settings ›
  Sender). The `From:` header must be that mailbox, or one it has *Send As* rights on. Otherwise Graph returns
  `ErrorSendAsDenied`. In fixed mode, turn on *Rewrite the From header*.
- **Send-as override.** Set *Send as mailbox* on the destination to send everything routed there from one
  mailbox, whatever the device put in MAIL FROM. The `From:` header is rewritten to that mailbox and the
  original sender is kept in `Reply-To`. Use this when devices use addresses that aren't real mailboxes in
  the tenant.
- **Recipients.** Graph takes recipients from the MIME headers. Envelope recipients that are missing from
  To/Cc/Bcc (blind copies some devices add) are added as `Bcc` automatically. Header recipients that
  aren't in the envelope are still delivered by Graph.
- **Size.** `sendMail` accepts about 4 MB per request after base64, which is about 3 MB of raw message. Larger
  messages are refused at the SMTP stage with `552` when routed to Microsoft.
- **Errors.** 429/5xx are retried (honoring `Retry-After`). 400/403/404 fail permanently, and the Graph error
  code and request-id are shown in the message log.

## Troubleshooting

**“Check access” passes but sending fails with `403 ErrorAccessDenied`.** Getting a token only proves the
tenant, client ID and secret/certificate are right; it says nothing about what the app may do. Check:

- **API permissions** lists **Microsoft Graph › `Mail.Send`** with Type **Application**. If it says
  *Delegated*, remove it and add it again as an application permission.
- **Admin consent** is granted (green check under Status).
- The permissions aren't only the SMTP OAuth ones (`SMTP.SendAsApp`, mailbox `FullAccess`). Those don't
  cover Graph; see the note in step 2.
- If you use **RBAC for Applications**, the sending mailbox is in the scoped group, and the role
  assignment is `Application Mail.Send`. Changes can take 30–60 minutes to apply.

After changing permissions, use **Send a test message**: it requests a new token. Normal deliveries reuse a
cached token for up to an hour.

**`ErrorSendAsDenied`.** The `From:` header isn't the sending mailbox or one it has *Send As* rights on.
Set *Send as mailbox* on the destination, or turn on *Rewrite the From header* in fixed-sender mode. (A
`Sender:` header naming another mailbox is removed automatically before sending.)

**`400 ErrorInvalidRecipients`, but a test message to the same address works.** Exchange reads recipients
from the message's own `To:`/`Cc:`/`Bcc:` headers, not the SMTP envelope, and rejects the whole message if
it can't parse one of them. The test message has clean headers; the device's may not: an unquoted display
name with a comma (`Smith, John <j@example.com>`), `;` between addresses, `undisclosed-recipients` without
`:;`, or a quoted address with no `<…>` (`"alerts@example.com"`).

To find out which, turn on **Settings › Delivery › Check address headers** (off by default; it parses the
address headers of every message). Messages with a malformed From, Sender, Reply-To, To, Cc or Bcc are then
rejected at the SMTP stage with `550 5.6.0 Malformed <header> header: …`, which names the header and the
problem and is also shown in the message log. Fix the device's settings, then turn the check off again.
