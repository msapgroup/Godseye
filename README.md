# GODSEYE

**Copyright and provenance:** MSAP Group LLC identifies the official project upstream at [msapgroup/Godseye](https://github.com/msapgroup/Godseye). See [COPYRIGHT.md](COPYRIGHT.md) for attribution, contributor/third-party ownership caveats, and official-release verification. The existing [GNU GPL v3 license](LICENSE) remains unchanged.

**Network intelligence, security operations, monitoring, reporting, and remote support — in one self-hosted platform.**

**Godseye EDR:** The Windows Agent reports Microsoft Defender real-time status and recent detections, with managed signature updates and quick scans. Optional YARA-X adds reviewed on-demand rule scans. [See the EDR setup and how-to](docs/GODSEYE_EDR.md). Godseye's YARA layer does not itself provide continuous protection or quarantine.

[![Godseye EDR status and actions on labeled demo endpoints](docs/screenshots/v431-godseye-edr-defender-guide.png)](docs/GODSEYE_EDR.md)

*Open the screenshot for the step-by-step EDR guide. The pictured endpoints use demo data; your screen shows live Agent reports.*

GODSEYE is built for **small and mid-sized MSPs, IT providers, and organizations** that need strong visibility and useful security tooling without taking on the cost and complexity of a large enterprise stack.

The goal is simple: bring the tools you use every day into one practical platform that you control.

**Self-hosted. Practical. Built for MSPs. Designed with the budget in mind.**

---


## Weather Alerts

Monitor the weather around your managed sites with a movable world map, ZIP-code city stars, live NWS observations and official alerts, NOAA radar, and a major-city ticker. Each user chooses their own refresh interval, including manual-only mode. Cities and preferences are saved to their account.

![Weather Alerts](docs/screenshots/v431-weather-alerts-toolbar-fixed.png)

Open **Weather Alerts** → select **Florida → Tampa** or **New York → Buffalo**. Use **Add city by ZIP** to monitor another location and **Auto-refresh** to set your update interval. Admins control access through the existing sidebar permissions.

[Weather Alerts guide, map controls, sources, and screenshots](docs/WEATHER_ALERTS.md)

Native dropdown menus across the app now use readable text and matching dark surfaces, including Cyber Tools and Reports.

## Dark workspace and custom dashboard

![Custom dashboard with live network, security, ticket, and linked-site cards](docs/screenshots/v431-custom-dashboard.png)

The refreshed dark workspace uses cyan, teal, violet, amber, and rose accents with continuous raised card borders. The original GODSEYE logo, existing Dashboard arrangement, and device workflows are preserved. Realistic device artwork appears in inventory, icon selection, and topology. Linked Sites uses the approved city artwork.

**How to customize:** Open **Dashboard → Customize dashboard → Customize cards**. Select **Add cards**, search the catalog, and add the cards you need. Choose a card size, then drag cards or use their arrow buttons to arrange them. **Save layout** stores your workspace for your account on this server; it is included in full backups. **Cancel** discards unsaved edits. **Reset** restores the default custom cards; select **Save layout** to keep that reset. Use **← Dashboard** to return to the original Dashboard.

![Searchable dashboard card catalog and size/order controls](docs/screenshots/v431-custom-dashboard-picker.png)

Cards show the app's current records and measurements, refresh while the dashboard is visible, and open the existing workspaces. Your assigned sidebar permissions determine which cards are available. Personal layout changes do not grant access to restricted features. Refresh and animation stop drawing while signed out or the tab is hidden. The Earth globe can spin, pause, or be dragged; reduced-motion preferences start it paused. World-map pulse locations use city coordinates; the routes are illustrative, while **Open Network Map** shows actual discovered topology.

Screenshots come from a running test instance with labeled demonstration endpoints and traffic samples. Your installation displays its own data. [See every refreshed page and the workspace guide](docs/CUSTOM_DASHBOARD.md).

### Audit Log activity cards

![Audit activity cards with search and clickable category summaries](docs/screenshots/v431-audit-activity-guide.png)

**How to use:** Open **Audit Log**, select a summary card or category, and search by user, action, IP, target, or recorded details. Click an activity card to expand it. Defender results appear as labeled protection fields and detection cards instead of a long JSON row. **Reset filters** restores the loaded activity list.

![Expanded Windows Agent audit entry with readable Defender results](docs/screenshots/v431-audit-defender-details.png)

The screenshots use labeled demonstration records; your app displays its own audit history. The view loads the latest 500 records, with 25 per page. Summary counts and filters apply to those loaded records. **Export latest CSV** exports up to 2,000 latest records independently of the on-screen filters. **Original record · technical view** preserves the recorded details for investigation. Existing access permissions and admin-only clearing protections remain in place. [Read the Audit Log guide](docs/AUDIT_LOG.md).

### Clickable summary cards

![Godseye EDR cards open protection, detections, pending actions, and rules](docs/screenshots/v431-edr-clickable-cards.png)

**How to use:** Click **Protected now** to see protected computers, **Needs review** to open detections, **Pending actions** to see queued/delivered commands, or **YARA rule pack** to open Rule Center. Choose **Show all endpoints/activity** to clear a filter. The screenshot uses labeled demo endpoints; your app uses live agent reports.

![Pending actions opened by clicking the EDR summary card](docs/screenshots/v431-edr-pending-actions.png)

The summary cards in **Network Findings**, **Windows Event Findings**, **Tickets**, and **Monitoring** also filter their matching records; **Show all** resets the list. **Reports** cards jump to history, schedules, the latest row, or PDF/CSV exports. Traffic summary cards open source settings or measured device usage. Existing Dashboard, Devices, Calendar, CRM, KB, Sites, and System Health card actions remain available. Use **Tab**, then **Enter** or **Space**, to activate a summary card with the keyboard. Existing role permissions apply to record actions.

### Animated network map preview

![Network Map Overview with moving connection pulses and a pause control](docs/screenshots/v431-map-animated-hops.png)

**How to use:** Watch the pulses move along the preview's connection lines. Select **Pause animation** or **Resume animation**, or select **Open Network Map** to inspect discovered topology. Motion is illustrative; the counters show live totals. The animation respects your operating system's reduced-motion preference. This screenshot shows an empty preview server; your server displays its own counts.


## Why GODSEYE

Small and growing MSPs often end up juggling separate products for discovery, monitoring, reporting, security investigations, Windows event collection, ticketing, remote support, email, and maintenance planning.

GODSEYE brings those workflows together so your team can spend less time moving between tools and more time understanding what is happening across the environments you manage.

Use GODSEYE to:

- Discover and track devices across managed networks.
- Monitor systems, websites, services, and network health.
- Investigate security findings and recurring failures.
- Review Windows Event findings from enrolled computers.
- Run built-in Cyber Tools for authorized security checks.
- Generate professional operational and security reports.
- Create and manage tickets from findings.
- Keep customer records, contacts, notes, and linked GODSEYE sites in CRM.
- Plan maintenance work with the built-in calendar.
- Connect supported email providers for operational workflows.
- Provide consent-based Windows remote support.
- Monitor the GODSEYE appliance itself.
- Keep your infrastructure and data under your control.

---

## See GODSEYE in action

Most gallery images are captures from the running app with representative sample data. The permissions panel is an interface illustration; the full backup card is captured from the running app. Older captures received a visual border refresh; the CRM screen was captured from the running app with a sample customer. Counts, findings, devices, and tickets shown here are examples, not live production results.

### Sign in

![GODSEYE sign-in screen](docs/screenshots/v431-login.png)

**How it works:** Sign in with your GODSEYE account to manage network devices, investigate security findings, coordinate MSP work, and keep your data on infrastructure you control.

Administrators can use **Reboot server** at the bottom of the sidebar. Confirm the prompt to restart the host; GODSEYE disconnects briefly while it starts again. Run the updated installer once to grant the service the narrow reboot permission.

### Dashboard

![GODSEYE Dashboard](docs/screenshots/v431-dashboard-map-logo.png)

**How it works:** The Dashboard gives you a quick view of device totals, security findings, traffic, monitored services, tickets, and appliance health. Select a summary or card to open the related workspace. The Network Map Overview shows illustrative map artwork alongside totals from the running app. Select **Open Network Map** to inspect actual network devices and connections. The preview includes moving clouds and pulsing illustrative routes anchored to city coordinates, and cards adapt to narrower screens without clipping their details.

### Devices and inventory

![GODSEYE Devices inventory](docs/screenshots/v431-devices-guide.png)

**How it works:** Search by device or address and filter the inventory by type, status, platform, or site. Open a device to review its identity, classification, first and last seen information, history, findings, and recent activity. Devices that discovery has not found can also be added manually.

### Remember devices after reconnecting

Manually entered device names and hostnames are stored separately from discovery results. On the device detail page, select **Save Identity** after editing the hostname; **Identity saved and remembered on this server** confirms it was stored. Existing saved names are migrated during the server upgrade. Names already lost before this upgrade must be entered again once.

Names, icons (including uploaded icons), types, classifications, and notes stay with a saved device when it goes offline, reconnects, changes IP address, or GODSEYE restarts. Discovery recognizes alternate spellings of the same MAC address and previously linked addresses. A saved offline device returning at its last IP address automatically reuses its saved identity, including when its reported MAC changes; a previously uncustomized duplicate at that IP is consolidated. Separately customized devices and ambiguous address matches are kept separate.

![Remember a changed private MAC address as an existing device](docs/screenshots/v431-device-memory.png)

**How to use:** Edit the device normally; no extra save or remember switch is needed. If a phone or other device changes both its IP and private Wi-Fi MAC address and appears as a new entry, confirm its identity, then open the new entry's **••• → Remember as existing device**. Select its original saved entry and choose **Remember device**. GODSEYE keeps that entry's name, icon, settings, and history and remembers both addresses. This action requires an administrator; it refuses to overwrite another customized device. Deleting the saved device also deletes its remembered addresses. A newly rotated private address at a different IP must be confirmed again, or use a fixed private address for that Wi-Fi network. Hostnames alone never join two devices.

### Device icons

![Home and IoT device icons in the picker](docs/screenshots/v431-device-icons-home.png)

![Security device icons in the picker](docs/screenshots/v431-device-icons-security.png)

**How it works:** In **Devices**, open a row's **•••** menu and choose **Change Icon**. Pick a category and an icon, then select **Save Icon**. GODSEYE keeps the existing router, NAS, VoIP phone, and other icons and now includes Roku player, Apple TV, Fire TV Stick, smart plug, Raspberry Pi, Ring and generic video doorbells, plus smart speakers, thermostats, locks, UPS units, POS terminals, badge readers, conference phones, projectors, and more. **Auto** suggests an icon from the device type and recognizable name or vendor; a manually selected icon always takes priority. Brand labels identify device types—the artwork is a device silhouette, not a vendor logo. You can still upload your own PNG, JPEG, or WebP icon (up to 256 KB).

### Network Map

![GODSEYE Network Map](docs/screenshots/v431-network-map-card.png)

**How it works:** Network Map turns collected discovery evidence into a visual view of devices and observed relationships. Select a device from the map to continue the investigation in its inventory record.

### Sites · Manage multiple GODSEYE installations

![GODSEYE Sites management](docs/screenshots/v431-sites-management.png)

**How it works:** Each location runs its own GODSEYE on a Raspberry Pi or server. On the remote installation, open **Sites** and generate a one-time pairing token. On the master installation, enter a location name, the remote HTTPS address reachable through your existing VPN, and that token. Supply its trusted PEM certificate if it uses a private certificate authority. The linked location appears as a card with real device, offline, finding, and ticket counts. Select it to view remote devices, findings, and tickets; edit device names and classifications, create or close tickets, and resolve findings. Refresh retrieves current data. The remote administrator can revoke the master under **Sites** at any time. GODSEYE does not set up the VPN.

### CRM · Customer records

![GODSEYE CRM customer card](docs/screenshots/v431-crm-live.png)

**How it works:** Select **CRM** in the sidebar. Choose **Add Customer**, enter the name and contact details, optionally select a linked GODSEYE site, and save. A successful save closes the new customer card; select the saved customer in the list to open it again. Select any customer card to edit its status, address, and internal notes. Add contacts to the customer card; each contact can have a role, email, and phone number. Search the customer list by name or email. Operators and administrators can edit records; only administrators can delete customers. Linking a site shows its name and a shortcut to the Sites workspace. Select **Upload files** in a saved customer card to add documents or pictures. Choose **Download** to retrieve them, or **Remove** to delete an old attachment. Files accept PNG, JPG, GIF, WebP, PDF, text, CSV, Word, and Excel formats up to 10 MB each. The screenshot shows a saved sample record; new installations start with an empty CRM.

### Knowledge Base · Repeatable MSP fixes

![GODSEYE Outlook setup KB article](docs/screenshots/v431-kb-outlook-guide.png)

**How it works:** Select **Knowledge Base** in the sidebar. Search for a keyword in article titles, products, categories, tags, troubleshooting notes, or numbered steps. Open the included **Set up Outlook on a Windows computer** guide to see the steps and illustrated images. The guide links to [Microsoft’s current Outlook instructions](https://support.microsoft.com/en-us/outlook/getstarted/add-an-email-account-to-outlook-for-windows). The illustrated step images explain the flow; they are not Microsoft product screenshots. Select **New article** to write your own fix with prerequisites, numbered steps, links, troubleshooting, and expected results. Save it, then upload pictures and documents; use **Copy image URL** to place an uploaded picture into a step. Operators and administrators can create and edit guides; administrators can delete old articles with their attachments. The initial Outlook guide is seeded once on upgrade, and deleting it will not recreate it on restart.

![GODSEYE new KB article editor](docs/screenshots/v431-kb-new-article.png)

**How to add a KB:** Open **Knowledge Base → New article**, enter a title, product, and a description of when to use it. Add each step and the expected result, then save. A successful save closes the new article card; select **Open article** or its entry in the list to return to it. Reopen **Edit article** to refine the instructions. Files accept PNG, JPG, GIF, WebP, PDF, text, CSV, Word, and Excel formats up to 10 MB each. Files are private to authenticated GODSEYE users.

### Calendar and maintenance planning

![GODSEYE Calendar](docs/screenshots/v431-calendar-guide.png)

**How it works:** Use Month, Week, Day, or List views to plan maintenance, reviews, appointments, and ticket work. Events can be created locally, linked to tickets, or synchronized with supported calendar providers after authorization.

### Email workspace

![GODSEYE Email workspace](docs/screenshots/v431-email-guide.png)

**How it works:** Connect a supported mailbox, browse folders, search messages, read and respond to email, and send generated GODSEYE reports from the same operational workspace. SMTP relay settings are available separately for automated notifications.

### System Health

![GODSEYE System Health](docs/screenshots/v431-system-health-guide.png)

**How it works:** System Health gives administrators one place to review the appliance, scanner, database, backups, integrations, CPU, memory, disk usage, storage growth, network activity, temperature, and uptime. Health checks, logs, backups, retention, services, and update controls are available from the same area.

### Users & Permissions

![GODSEYE Users and Permissions](docs/screenshots/v431-permissions-restore.png)

**How it works:** Admins open **Users & Permissions** to see a searchable **User Accounts** card. Select an account to edit its own sidebar permissions in the central card, choosing **Full**, **Read-Only**, or **No Access** for each section, then **Save Changes**. The access change is audited and the affected account's sessions are revoked so the new permissions take effect at next login. **Reset to Role Defaults** removes individual overrides. The **Create New User** card sets an account's display name, username, temporary password, and role; select the new account afterward to customize its rights. The **Role Guide** explains Admin, Operator, Auditor, and Read-Only access. An expandable **Manage role-wide defaults** section retains the existing shared role settings. Admin permissions remain full access, and only Admin can manage users and rights. **No Access** hides the sidebar item and blocks direct API requests; **Read-Only** blocks write actions. The screenshot is captured from the running app using its approved Godseye logo and labeled demonstration accounts.

**Reset a user's password:** Select the user's account card and choose **Reset password**. Enter a temporary password twice and select **Reset password**. Give it to the user through a secure channel. GODSEYE ends their existing sessions and requires them to set a new password at their next sign-in. This does not reset MFA. To change your own password, use **Change Password** in your account settings.

![GODSEYE admin password reset card](docs/screenshots/v431-user-password-reset.png)

Only an Admin can change users, roles, or permissions.

### Full backup and restore

![GODSEYE Backup and Restore controls](docs/screenshots/v431-backup-automation.png)

**How to use:** Sign in as an administrator and open **System Health → Backup & Restore**. Choose **Download Full Backup** to download a portable ZIP, and set how often GODSEYE should remind you. A banner appears after sign-in when a download is overdue or a shared-drive backup has failed. The download date records when the browser started the download; confirm the ZIP was saved successfully.

To send backups to a shared drive, first mount the SMB/CIFS share at `/var/lib/godseye/offsite` on the GODSEYE Linux server and give the `godseye` service account permission to write to it. The service is restricted to writing under `/var/lib/godseye`; a mount elsewhere may fail its connection test. Configure the operating system to reconnect the share after reboot. Enter the absolute mount-point path, select **Test Connection**, enable shared-drive backup, choose the daily UTC hour and retention count, and select **Save Settings**. **Back Up to Share Now** creates and verifies a fresh copy immediately. The app checks that the destination is a mounted SMB share so it will not silently save to a local folder when the share is disconnected. The page shows the last successful copy and any error; failed scheduled attempts retry later.

**Attached local disk:** Connect an already formatted disk to the server. Under **Attached Disk Backup**, choose it from **Backup drive** and select **Test Disk** or **Save Disk Settings**; GODSEYE automatically mounts an available unmounted disk and creates a private backup folder without formatting the disk. The standard server installer installs the mounting helper, so run the installer when upgrading. Enable the disk option, choose its daily UTC hour and retention count, and save. **Back Up to Disk Now** creates a copy immediately. GODSEYE verifies the saved filesystem UUID and automatically remounts that disk when needed for a scheduled backup. The selected disk must be separate from the GODSEYE data disk and have a supported filesystem and UUID. A drive already mounted elsewhere must be writable by the GODSEYE service to be selected. If a different disk is mounted at the automatic backup location, GODSEYE reports an error instead of replacing it. To change disks, disable disk backups and clear the saved selection, then safely unmount the previous disk using Linux before choosing another. Disk and shared-drive backups can both run with independent schedules and status.

Each portable ZIP contains the integrity-checked database, configuration snapshot and appliance encryption key. It includes data stored inside the database; separately stored files such as packet captures are not included. The ZIP is **not encrypted** and the existing restore supports archives and databases up to 256 MB. Restrict access to the share and keep an additional protected copy. To restore, open **System Health → Advanced appliance settings and diagnostics → Full Backup & Server Restore**, select the ZIP, choose **Restore from ZIP**, and restart GODSEYE services after the restore. Test restores on a separate server.

### Remote Access

![GODSEYE Remote Access](docs/screenshots/v431-remote-access-guide.png)

**How it works:** Enroll a Windows computer with the GODSEYE Agent, select an online system, and request a remote session. The person at the Windows computer must approve screen sharing before the session begins. Sessions start view-only, and remote keyboard or pointer control requires a separate approval. Either side can end the session.

### Windows Event Findings

![GODSEYE Windows Event Findings](docs/screenshots/v431-event-findings-guide.png)

**How it works:** Enrolled Windows computers can send selected Critical, Error, and Warning events to GODSEYE over HTTPS. Repeated events are grouped into findings so technicians can review the message, use Suggested Fix guidance, recheck the condition, resolve the finding, or create a ticket.

### Cyber Tools

![GODSEYE Cyber Tools](docs/screenshots/v431-cyber-tools-overview.png)

**How it works:** Cyber Tools provides focused security and troubleshooting utilities for systems you own or are authorized to administer. Each card contains its target, available options, run controls, and structured result.

![Endpoint Security Posture readable report](docs/screenshots/v431-endpoint-posture-report.png)

**Read scan results:** Open **Cyber Tools**, then select **Review posture** or run another tool. Reports show labeled count tiles and expandable sections for endpoints, checks, warnings, and findings. Select a section heading to expand or collapse it; scroll inside a large report to read every item. **Create finding** and **Create ticket** retain their existing actions. **Export JSON** downloads the complete stored report. The same readable detail layout is used in Network Tools, Defender/ClamAV/YARA command results, integration analytics, and software-update preflight/results. Embedded JSON from endpoint scans is expanded into labeled fields. Screenshot data is demonstration data, not a security assessment of your network.

**Microsoft Windows Updates:** Open its sidebar item to load enrolled Windows computers automatically. Select a computer's scan control to request its update inventory; an empty list or API error is shown explicitly instead of leaving the page loading.


| Tool | What it does |
| --- | --- |
| Network Exposure Scan | Runs bounded network discovery and port checks against an authorized private host or network. |
| Endpoint Security Posture | Reviews enrolled Windows endpoint reachability, agent health, updates, errors, and security state. |
| Windows Defender Response | Select an enrolled Windows PC to review Defender protection and recent detections, run a quick scan, or have an admin confirm removal of active threats. The PC needs the updated Windows Agent and enabled Microsoft Defender Antivirus. |
| ClamAV Second Opinion | Update ClamAV signatures with FreshClam and scan Windows user profiles on an enrolled PC. ClamAV must be installed and configured on that PC. |
| Web & TLS Audit | Reviews HTTPS, certificates, redirects, and important web security headers. |
| Malware & IOC Scan | Checks supported hashes, IP addresses, domains, and uploaded files with configured security engines. |
| DNS & Email Security | Reviews MX, SPF, DMARC, DKIM, CAA, address records, and related DNS security information. |
| Linux Security Audit | Runs a read-only security assessment of the GODSEYE appliance using the configured audit engine. |
| Network Threat Detection | Reviews alerts from an existing supported network-threat feed. |
| Evidence Capture | Captures a bounded packet sample from a validated network interface for troubleshooting or evidence collection. |

After a run, review the structured result and scan history. Where supported, results can be turned into Findings or Tickets, exported, or scheduled for another check.

![Network Threat Detection Suricata setup guide](docs/screenshots/v431-suricata-setup-guide.svg)

**Network Threat Detection setup:** The **Setup Required** badge means GODSEYE has not detected a readable Suricata EVE alert log yet. On the GODSEYE server or the Linux sensor watching the network, install and start Suricata:

```bash
sudo apt update
sudo apt install -y suricata
sudo systemctl enable --now suricata
sudo systemctl status suricata
sudo ls -l /var/log/suricata/eve.json
```

Then open **Cyber Tools → Network Threat Detection**, use `/var/log/suricata/eve.json` as the log path, and select **Review alerts**. If GODSEYE cannot read the file, add the service account that runs GODSEYE to a log-readable group such as `adm`, then restart GODSEYE:

```bash
sudo usermod -aG adm godseye
sudo systemctl restart godseye
```

![Windows Defender best-practice setup guide](docs/screenshots/v431-defender-best-practices-guide.svg)

**Windows Defender best-practice setup:** Use this before relying on **Cyber Tools → Windows Defender Response** for review, quick scans, or admin-confirmed threat removal. On each managed Windows computer, open **PowerShell as Administrator** and confirm Defender is healthy:

```powershell
Get-MpComputerStatus
Update-MpSignature
```

Recommended baseline settings:

```powershell
Set-MpPreference -MAPSReporting Advanced
Set-MpPreference -SubmitSamplesConsent SendSafeSamples
Set-MpPreference -PUAProtection Enabled
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -DisableBehaviorMonitoring $false
Set-MpPreference -DisableIOAVProtection $false
Set-MpPreference -DisableScriptScanning $false
Set-MpPreference -EnableControlledFolderAccess Enabled
```

Then open the **Windows Security** app and verify **Virus & threat protection → Manage settings → Tamper Protection** is **On**. For business-managed devices, use Intune, Group Policy, or Microsoft Defender for Endpoint policy so users cannot weaken the baseline. Keep exclusions narrow, documented, and reviewed; broad exclusions such as an entire user profile or downloads folder can hide malware. Microsoft references: [manage Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/configuration-management-reference-microsoft-defender-antivirus), [tamper protection](https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview), and [PowerShell Defender cmdlets](https://learn.microsoft.com/en-us/powershell/module/defender/).

**Malware response:** In **Cyber Tools → Windows Defender Response**, select a PC and choose **Review threats**. If a scan is needed, select **Quick scan** and use **Check status** to see the agent result. An admin can select **Remove threats**, enter the exact PC name, and review the result after Defender runs `Remove-MpThreat`. This command acts on all active threats Defender detected on that PC; review the PC again to verify the outcome. In **ClamAV Second Opinion**, update signatures first, then scan Windows user profiles. ClamAV on Windows does not provide on-access protection, so keep Defender enabled for real-time coverage. Both endpoint cards require Windows Agent 2.4.5; install the [current agent release](https://github.com/msapgroup/Godseye/releases/tag/v4.31.0-agent-2.4.5) before using them.

![GODSEYE Cyber Tools result](docs/screenshots/v431-cyber-tools-working.png)

### Windows agent support tickets

![Confirmed Windows agent ticket in the Ticket Portal](docs/screenshots/v431-agent-ticket-receipt.png)

**How it works:** Right-click the Windows tray icon and select **Submit Ticket**. Enter your name, category and issue notes, then submit. **Queued** means the request is saved on that Windows user’s profile; wait for **Ticket Submitted** with a ticket number to confirm server receipt. Pending tickets survive tray restarts and retry with the same request ID. If receipt is delayed, open **Submit Ticket** again to see the last delivery error, and verify Agent Status points to the server whose **Tickets** workspace you are checking. The screenshot shows a sample ticket created through the authenticated agent API.

### About GODSEYE

![GODSEYE About](docs/screenshots/godseye-about.png)

**How it works:** About GODSEYE explains the four parts of the platform: network discovery and device intelligence, security investigation, day-to-day MSP workflows, and self-hosted control of your operational data. Select **GODSEYE Wiki** or **Open Wiki** to open the setup, configuration, and feature guides in a new tab while keeping the app open.

#### Legal Notice

Select **License & Legal Notice** beside the Wiki button to read the user-responsibility, warranty, liability, and GPL notices. Select **Terms of Use** beneath those buttons for the operational terms card. You can switch between the two cards without closing them. **View GNU GPL v3.0** opens the complete bundled license in a new tab and works without Internet access. Close with **Close**, **×**, **Escape**, or by clicking outside the card; keyboard focus returns to the About-page button. These notices are informational and do not require an acceptance checkbox or change app permissions.

![GODSEYE License and Legal Notice card](docs/screenshots/v431-about-license-notice.png)

![GODSEYE Terms of Use card](docs/screenshots/v431-about-terms-of-use.png)

The notices preserve GNU GPL v3.0 rights and exclusions required by applicable law; they do not guarantee immunity from every claim. [Read the legal-notice guide](docs/LEGAL_NOTICES.md).

---

## Designed for day-to-day MSP operations

GODSEYE is not just a passive device list. It is designed as an operator-facing platform that connects discovery, monitoring, diagnostics, findings, tickets, reporting, remote support, integrations, and administration.

A typical workflow can look like this:

1. **Discover** devices on the managed network.
2. **Classify** known equipment and investigate anything unfamiliar.
3. **Monitor** important systems, services, websites, and infrastructure.
4. **Investigate** findings, device changes, and recurring failures.
5. **Use Cyber Tools** when deeper troubleshooting or authorized security checks are needed.
6. **Create a Ticket** when work needs to be assigned or tracked.
7. **Schedule the work** on Calendar when maintenance or follow-up is required.
8. **Use Remote Access** when an enrolled Windows user approves a support session.
9. **Generate Reports** for internal review or client communication.
10. **Review System Health** to make sure the GODSEYE appliance itself remains healthy.

---

## Network intelligence and device management

GODSEYE helps answer practical questions such as:

- What is connected right now?
- What new device just appeared?
- Which known device changed addresses?
- What systems went offline or came back online?
- Which services are failing repeatedly?
- Are DNS, reachability, or packet-loss issues recurring?
- Which findings need investigation?
- What changed while nobody was watching?

Core network capabilities include:

- Device discovery and inventory
- First-seen and last-seen tracking
- Device classification and friendly naming
- Address and status history
- New-device and reconnect events
- Network topology
- Device-focused findings and diagnostics
- Bounded network tools
- Service and website monitoring
- Alert rules
- Traffic-source integrations
- Audit history

---

## Monitoring and findings

GODSEYE turns repeated operational problems into findings your team can work.

Monitoring can cover configured services, websites, infrastructure, device availability, DNS behavior, reachability, and other supported conditions. Findings can then be reviewed, rechecked, resolved, or converted into tickets.

Alert rules can be used for conditions such as device bursts, offline duration, address changes, reconnect activity, scanner health, and other operational events.

---

## Windows management

### Windows Agent

The GODSEYE Windows Agent is the recommended way to connect supported Windows workstations and servers.

**Unsigned installer — Windows warning:** The GODSEYE Windows Agent 2.4.5 Setup EXE and MSI are not digitally signed (Authenticode). Windows SmartScreen may warn that the app is unrecognized, and User Account Control may show **Unknown publisher**. These warnings are expected for this unsigned build. Download the installer from this repository or its official GitHub release; published SHA-256 checksums let you verify that the file matches the release.

Use the [Agent 2.4.5 release](https://github.com/msapgroup/Godseye/releases/tag/v4.31.0-agent-2.4.5) for Remote Access, Cyber Tools, and optional EDR. If the service runs but no tray icon appears, follow the [2.4.5 tray startup repair](docs/WINDOWS_AGENT.md#windows-service-and-tray).

**Keep the server and agent in sync:** Use the full application ZIP from the release to install or upgrade the server (`sudo ./install.sh` or `sudo ./install.sh --upgrade`). Then run the current **Agent 2.4.5 Setup** on Windows computers. Setup replaces existing 2.4.5 and mismatched 2.5.x installations in place. Valid enrollment skips token entry; missing or damaged settings open the connection page. The server shows the actual last-reported endpoint version until its next heartbeat.

![Windows Agents: current 2.4.5 installer and reported endpoint versions](docs/screenshots/v431-windows-agent-245.png)

**Enrollment and connection settings:** A new install asks for the server URL and current token. An enrolled upgrade keeps its protected key and settings, with an explicit choice to change the URL or TLS settings. TLS verification is enabled by default; the TLS page also offers an explicit self-signed option for a trusted LAN. Setup now checks the tray readiness in the installing Windows session. Confirm a new heartbeat in the app to verify the connection.

![Agent 2.4.5 Setup: preserve existing enrollment or repair the connection](docs/screenshots/agent-245-setup-existing-enrollment.png)

**How to upgrade:** Run Setup and choose your EDR component. Select **Keep existing enrollment and connection settings** to preserve the computer identity and protected key. To correct the server URL or certificate settings, select **Change server connection or TLS settings**; leave the token blank to keep the existing key.

![Agent 2.4.5 Setup: certificate verification choices](docs/screenshots/agent-245-setup-tls.png)

**How to enroll a new computer:** Enter the complete server URL, including its port if needed, and a current enrollment token from GODSEYE. Keep certificate verification enabled for a server with a trusted HTTPS certificate. Use the explicit self-signed option only for your trusted LAN server. Finish Setup, check the tray, and confirm the computer appears with a fresh heartbeat. A pending token alone is not completed enrollment; Setup will ask for connection settings again if no usable enrollment key exists.

**Choose EDR during setup:** Run **GODSEYE-Windows-Agent-x64-Setup-2.4.5.exe**, click **Next** on Welcome, and choose **Install Godseye EDR scanner (YARA-X)** or **Agent only (skip Godseye EDR scanner)**. This choice appears before enrollment on both new and previously enrolled computers. A direct MSI install does not show this screen. The Windows build checks the actual Setup.exe screens for both cases and saves screenshots in its **GODSEYE-Agent-2.4.5-Setup-EDR-screens** artifact.

![Agent 2.4.5 Setup: choose optional Godseye EDR or Agent only](docs/screenshots/agent-245-setup-edr.png)

Enrollment uses a one-time token created from GODSEYE. After enrollment, the agent keeps its identity and protected credentials on the Windows computer so normal reinstall or upgrade operations can preserve the enrolled system.

The agent communicates outbound to GODSEYE over HTTPS and can support:

- Windows Event collection
- Agent health and status
- Operator-requested event collection
- Endpoint posture information
- Consent-based remote support

The Windows Agent does not provide an unrestricted remote shell.

### Windows Event Findings

The agent reads selected Critical, Error, and Warning Windows Event records locally and sends them to GODSEYE. Recurring events are grouped into findings to reduce noise and give technicians a clearer operational view.

A finding can include:

- Event details
- Suggested Fix guidance
- Documentation links
- Recheck
- Resolve
- Create Ticket

WinRM can also be used as an agentless fallback where appropriate, but the Windows Agent is the preferred path.

### Consent-based Remote Access

Remote support is designed around local-user approval.

A remote session requires the user at the Windows computer to approve screen sharing. The session begins in view-only mode. Keyboard and pointer control require an additional approval.

The remote channel is limited to the supported screen, pointer, keyboard, and wheel operations. The local user can stop sharing, and the GODSEYE operator can disconnect the session from the portal.

---

## Ticket Portal

Ticket Portal helps MSP teams move from detection to tracked work.

Tickets can be created manually or from supported Findings and Event Findings. They can include:

- Priority
- Assignee
- Status
- Work notes
- Linked devices or findings
- Calendar scheduling
- Resolution and closure tracking

Ticket assignees come from GODSEYE application users, helping keep operational ownership inside the platform.

---

## Reports

GODSEYE can generate reports for operational review and client communication, including:

- Network Summary
- Device Inventory
- Security Findings
- Availability and Monitoring
- Integrations Health
- Traffic Usage
- Audit Activity
- Device Changes

Supported reports can be exported to common formats, and generated reports can be shared through a connected mailbox where configured.

---

## Integrations

GODSEYE supports integrations that add network, infrastructure, communication, and operational context.

Depending on your environment, integrations can include supported:

- DNS and filtering platforms
- Network controllers
- SNMP-capable infrastructure
- Traffic sources
- Gmail
- Microsoft 365
- Google Calendar
- Microsoft calendars
- Webhooks
- ntfy
- SMTP delivery

Integration availability depends on the software and services configured on your appliance.

---

## Movable dashboard and workspace cards

Supported GODSEYE pages allow users to rearrange cards and navigation for their own workflow.

Use the layout controls to:

- Reorder supported page cards.
- Reorder sidebar navigation.
- Move items between supported navigation groups.
- Reset the page layout.
- Reset the sidebar layout.

Layouts are saved for the signed-in user, so one technician's preferred arrangement does not overwrite another user's layout.

---

## Built-in network tools

![GODSEYE Network Tools workspace](docs/screenshots/v431-tools-workspace.png)

Open **Tools** and choose a diagnostic card to check a host, look up DNS, inspect device information, or test network availability. The example targets shown are demonstration values.

The authenticated Network Tools workspace includes practical troubleshooting and administration functions such as:

- Ping
- Traceroute
- DNS Lookup
- Bounded TCP Port Scan
- Device Information
- Network Discovery
- Wake-on-LAN
- Gateway checks
- Internet checks
- Website monitoring

Network scanning functions are constrained to appropriate authorized targets where applicable.

---

## Traffic visibility

GODSEYE only reports traffic information that the configured source can actually observe or provide.

A Raspberry Pi or Linux appliance connected as a normal LAN client cannot automatically see all traffic moving between every other client and the router.

Per-device traffic visibility can come from supported sources such as:

- Controller counters
- Attributable SNMP data
- SPAN or mirrored switch ports
- Inline or gateway deployments

Choose the traffic source that matches the network you manage.

---

## Security model

GODSEYE is designed as a local-first, self-hosted platform.

The web application runs under an unprivileged service account, while privileged collection functions are separated into services that receive only the permissions needed for their job. Protected integration credentials and secrets are encrypted at rest with the appliance key.

Security controls include:

- Session protection
- CSRF defenses
- Security headers
- Account lockout
- Password controls
- TOTP multi-factor authentication with backup codes
- Role-based permissions
- Audit history
- Protected secrets
- Controlled administrative actions

Supported roles include administrators, operators, auditors, and read-only users.

GODSEYE is intended for trusted LAN or VPN access. Do not expose the application directly to the public Internet. HTTPS can be configured through the included reverse-proxy helper.

---

## Installation

GODSEYE installs directly on supported Raspberry Pi OS, Debian, or Ubuntu-style Linux systems using systemd. Python 3.11 or newer is required for the updated security dependencies. Docker is not required. On 32-bit Raspberry Pi OS, installation also prepares the tools needed to build Pillow from source.

### Storage recommendation

For continuous monitoring, SSD or NVMe storage is strongly recommended.

Faster storage improves:

- Database activity
- Dashboard response
- Log processing
- Report generation
- Updates
- Backups
- Evidence capture

SD-card and hard-drive installations can work, but SSD-class storage is the better choice for a production MSP appliance.

**Raspberry Pi USB drive power:** If GODSEYE runs from a USB SSD or hard drive, use a drive with its own power supply or connect it through a powered USB hub. A drive drawing too much power from the Pi can cause low-voltage warnings, slowdowns, instability, or unexpected drive disconnects. Use a suitable power supply for the Raspberry Pi as well. Shut down the server before changing drive connections. To check for low-voltage or throttling events on a Raspberry Pi, run `vcgencmd get_throttled`; `throttled=0x0` indicates no reported events since startup.

### Fresh install

Choose either option on a supported Raspberry Pi OS, Debian, or Ubuntu-style Linux host. Run the installer from the directory containing `install.sh`.

**Option 1 — Download the server ZIP:** Download the current [server release](https://github.com/msapgroup/Godseye/releases/latest), then extract it into a working directory:

    mkdir -p ~/godseye
    unzip GODSEYE-server*.zip -d ~/godseye
    cd ~/godseye
    chmod +x install.sh
    sudo ./install.sh --fresh

If the release asset has a different filename or extracts into a subfolder, adjust the path so that you run the included `install.sh`.

**Option 2 — Clone the repository:** With Git installed, clone the current `main` branch into a new directory:

    git clone --depth 1 --branch main https://github.com/msapgroup/Godseye.git ~/godseye
    cd ~/godseye
    chmod +x install.sh
    sudo ./install.sh --fresh

The clone follows the latest `main` branch; use the release ZIP when you want a specific packaged release. Use a directory that does not already exist for the clone.

When installation completes, open:

    http://YOUR-GODSEYE-IP:8080

The built-in administrator username is **admin**.

GODSEYE ships with **no default admin password**. The first-run setup page requires you to create one.

### Upgrade an existing appliance

Extract the new GODSEYE server package into a temporary directory and run:

    chmod +x install.sh
    sudo ./install.sh --upgrade

The upgrade process preserves the GODSEYE data and configuration directories and performs the required migration and backup checks before starting the updated application.

If the installer reports a failure creating `/opt/godseye/.venv`, check the message immediately above the line number. On Debian or Ubuntu, repair the matching virtual-environment package and retry from the extracted release directory:

    sudo apt-get update
    sudo apt-get install --reinstall python3-venv
    df -h /opt/godseye
    sudo ./install.sh --upgrade

The installer uses `/usr/bin/python3` to match the distribution package and tests virtual-environment creation before stopping existing services. If the check still fails, retain the complete Python error output to distinguish a missing `ensurepip` package from a full disk or filesystem problem.

### Useful maintenance commands

If Windows Update status shows **Internal Server Error**, agent heartbeats fail,
or the dashboard intermittently marks a running agent offline, check the server log:

    sudo journalctl -u godseye-web.service --since "30 minutes ago" --no-pager

Repeated `sqlite3.OperationalError: database is locked` requires the updated server
package: extract it separately and run `sudo ./install.sh --upgrade`. The fix moves
scanner DNS/ping probes outside database write transactions, releases each WinRM
source's writes before polling the next source, and prevents optional session
activity timestamps from blocking authenticated polling. Permissions, CSRF checks,
and session expiry remain enforced. Agent **2.4.5** enrollment is preserved; this
server fix does not require reinstalling the Windows agent. Verify that **Windows
Agents & Updates** shows advancing heartbeats and that **Scan Microsoft Updates**
can complete without a server error. An `unreachable network` message still requires
checking the agent's LAN/VPN route and configured server URL.

    sudo ./install.sh --doctor
    sudo systemctl status godseye-web
    sudo systemctl status godseye-scanner
    sudo journalctl -u godseye-web -n 100 --no-pager

The web service listens on port **8080** by default. HTTPS can be placed in front of it with the included reverse-proxy helper.

---

## Data and backups

The primary GODSEYE database is stored under the appliance data directory and uses SQLite with write-ahead logging.

GODSEYE supports:

- Integrity-checked backups
- Pre-restore safety backups
- Retention controls
- Configuration portability
- Protected application secrets
- Backup and restore administration from the platform

Before major changes, keep a current verified backup of the appliance.

---

## Updates and production operation

GODSEYE supports staged application updates with integrity verification and preflight checks.

Production controls include:

- Scheduled backups
- Retention policies
- Configuration export and import
- Notification delivery history
- HTTPS setup
- Audit search and export
- Confirmation-gated administrative actions

Updates preserve the GODSEYE data directory and configuration and create a safety backup before application files are replaced.

---

## Development and testing

For local development:

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    PYTHONPATH=. pytest -q
    python -m compileall app

Hardware-dependent behavior should also be validated on the target appliance, particularly privileged packet collection, system services, thermal information, and real infrastructure integrations.

---

## Documentation

Additional documentation is available under the **docs** directory, including:

- Installation and usage guidance
- Windows Agent documentation
- Cyber Tools configuration
- Appliance hardening
- Discovery and topology
- Integrations and reporting
- Production management
- Screenshot gallery and capture notes

See the [complete screenshot gallery](docs/SCREENSHOTS.md) for additional GODSEYE interface views.

---

## Built for MSPs without forgetting the budget

GODSEYE is designed for MSPs that want useful visibility and security capabilities without building their operations around a collection of expensive enterprise products.

It gives small and mid-sized teams a practical platform they can host, understand, operate, and grow with.

**GODSEYE — Powerful MSP tools without the enterprise price tag.**

---

## Authorized use

Deploy GODSEYE only on networks and systems you own or are authorized to administer, monitor, test, or support.

Review the repository license before redistribution.

## License

Copyright (c) 2026 MSAP Group LLC.

GODSEYE is licensed under the [GNU General Public License v3.0](LICENSE) (GPL-3.0-only). Third-party components retain their respective licenses.
