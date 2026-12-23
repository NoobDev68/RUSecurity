"""English explanations for hardening checks, keyed by stable rule id."""

TRANSLATIONS = {
    'lsa_lmcompat': {
        'note': 'Levels below 3 allow LM and NTLMv1 — their hashes are cracked in minutes.',
        'risk': 'Value 5 (NTLMv2 only): old NAS, printers and Windows XP/2003 servers that support only NTLMv1/LM will no longer authenticate.'},
    'lsa_runasppl': {
        'note': 'Prevents reading LSASS memory, where account dumps are taken from.',
        'risk': 'Reboot required. Third-party antivirus, backup tools and debuggers that read LSASS may stop working; if sign-in fails, remove RunAsPPL and reboot. Value 2 also enables UEFI locking.'},
    'lsa_restrictanon': {
        'note': 'Anonymous access allows enumerating accounts and resources.',
        'risk': 'Network devices and programs that connect without credentials (old NAS, printers) may stop seeing shares.'},
    'lsa_restrictanonsam': {
        'note': 'Otherwise the account list can be obtained through anonymous SAM access.',
        'risk': 'Programs that enumerate users without signing in will stop seeing them.'},
    'lsa_limitblank': {
        'note': 'Accounts without a password can be used to sign in over the network without authentication.',
        'risk': 'Accounts with empty passwords will no longer sign in over the network; local sign-in remains.'},
    'lsa_nolmhash': {
        'note': 'An LM hash truncates a password to 14 characters and is cracked in minutes.',
        'risk': 'Existing LM hashes remain until the password changes; systems that require LM (Windows 9x/XP, old network devices) will fail to authenticate.'},
    'lsa_wdigest': {
        'note': 'WDigest keeps plaintext passwords in LSASS memory — Mimikatz extracts them.',
        'risk': 'Rare programs that obtain passwords through WDigest (old VPN/SSO clients) may ask for credentials again.'},
    'lsa_restrictntlm': {
        'note': 'Without a restriction, credentials can be sent to a third-party server.',
        'risk': 'Value 2 blocks all outgoing NTLM: access to shares and printers that do not use Kerberos will disappear. Enable deliberately.',
        'how_to': 'secpol.msc → Local Policies → Security Options → “Network security: Restrict NTLM...” → “Require NTLMv2 session security and refuse LM and NTLM” or “Deny all”.'},
    'ntlm_restrict_receive': {
        'note': 'Without a restriction, the computer accepts NTLM authentication vulnerable to interception and relay attacks.',
        'risk': 'Value 2 blocks all incoming NTLM: access from NTLM devices will disappear. Level 1 only enables auditing and breaks nothing.',
        'how_to': 'secpol.msc → Local Policies → Security Options → “Network security: Restrict NTLM: Incoming NTLM traffic” → “Audit incoming NTLM traffic” or “Deny all accounts”.'},
    'ntlm_audit_receive': {
        'note': 'Without auditing, NTLM authentication attempts are invisible — password guessing and relay attacks go unnoticed.',
        'risk': 'Event log entries about NTLM authentication will appear; busy machines may generate many.'},
    'rdp_enabled': {
        'note': 'Remote Desktop is enabled: the lock screen and some network services are reachable before sign-in.',
        'risk': 'If you connect to this computer remotely, access will disappear.',
        'how_to': 'Settings → System → Remote Desktop → turn off “Remote Desktop”.'},
    'rdp_nla': {
        'note': 'Without NLA, the lock screen and some network services are reachable before sign-in.',
        'risk': 'Clients without NLA support (old Windows, hardware terminals, third-party RDP clients) will not connect.'},
    'rdp_layer': {
        'note': 'Without TLS, RDP traffic is sent unencrypted (CredSSP / man-in-the-middle vulnerability).',
        'risk': 'Clients that do not support TLS (Windows XP/2003) will not connect.'},
    'rdp_encrypt': {
        'note': 'Without a minimum level, RDP allows weak traffic encryption.',
        'risk': 'Legacy RDP clients with low encryption levels will not connect.'},
    'smb1_server': {
        'note': 'SMB1 is vulnerable (EternalBlue/WannaCry) and is not needed by modern systems.',
        'risk': 'Devices that support only SMB1 (old NAS, network printers, Windows XP) will no longer be accessible.'},
    'smb_guest': {
        'note': 'Guest access to shares bypasses authentication.',
        'risk': 'Guest connections to shares and old NAS devices that require guest access will stop working.'},
    'smb_sign_server': {
        'note': 'Protects against SMB traffic tampering (relay attacks).',
        'risk': 'Old storage devices and clients with signing disabled may stop connecting; SMB speed may decrease slightly.'},
    'smb_sign_client': {
        'note': 'Protects against SMB traffic tampering (relay attacks).',
        'risk': 'Access to old NAS and network drives without signing support will become impossible; a slight load increase is possible.'},
    'llmnr': {
        'note': 'LLMNR is intercepted (Responder) to steal hashes.',
        'risk': 'Device discovery and local name resolution may worsen (printers, media servers, names without DNS).'},
    'fw_domain': {
        'note': 'A disabled firewall allows incoming connections from the network.',
        'risk': 'In a domain this profile is usually managed by Group Policy — the value may return after the next policy refresh.'},
    'fw_private': {
        'note': 'A disabled firewall allows incoming connections from the local network.',
        'risk': 'Programs and games for which the firewall was manually disabled will stop accepting connections until a rule is added.'},
    'fw_public': {
        'note': 'On a public network a disabled firewall exposes the computer to outside connections.',
        'risk': 'Programs that wait for incoming connections (messengers, games, remote access) will not work without an exception rule.'},
    'ps_scriptblock': {
        'note': 'Without it, obfuscated PowerShell code leaves no traces.',
        'risk': 'The event log grows and script execution load increases slightly; script text, including sensitive data, is written to the log.'},
    'ps_module': {
        'note': 'Without the module log you cannot see which modules a script loaded.',
        'risk': 'A slight increase in log size and PowerShell load.'},
    'ps_transcript': {
        'note': 'Writes all PowerShell input and output to files — useful for incident response.',
        'risk': 'Uses disk space and may store sensitive data (for example passwords from commands).'},
    'evt_security_size': {
        'note': 'A small log is soon overwritten and loses attack traces.',
        'risk': 'The Security log will use more disk space (up to 20 MB); the change applies after the event log service restarts.'},
    'evt_service': {
        'note': 'A disabled event log service means no event records at all.',
        'risk': 'If the service was disabled deliberately (for example on a low-power machine), it will start logging again — disk and memory usage return.'},
    'wu_noautoupdate': {
        'note': 'Disabled automatic updates leave the system without fixes.',
        'risk': 'Windows will start downloading and installing updates itself: unexpected reboots and load are possible if updates have not been installed for a long time.'},
    'wu_server': {
        'note': 'Updates do not come from Microsoft servers. Normal in a domain; on a home computer it is a sign of tampering.',
        'risk': 'In a domain this may be a legitimate WSUS server — changing it will break updates.',
        'how_to': 'gpedit.msc → Computer Configuration → Administrative Templates → Windows Components → Windows Update → “Specify intranet Microsoft update service location” → “Not configured”.'},
    'defender_pua': {
        'note': 'PUA are advertising, spyware and unwanted programs installed with wanted software and not classified as viruses.',
        'risk': 'Defender will start blocking and flagging unwanted programs, including bundles and adware; some trusted but “grey” programs may stop launching.'},
    'asr_lsass': {
        'note': 'Blocks reading LSASS memory (Mimikatz) from untrusted processes.',
        'risk': 'Third-party antivirus, backup tools and agents that read LSASS may stop working; the rule can be disabled for compatibility.'},
    'asr_wmi': {
        'note': 'Blocks creating WMI subscriptions (EventConsumer), which malware uses to persist without files.',
        'risk': 'Legitimate programs using WMI subscriptions (monitoring, enterprise agents) may no longer create them.'},
    'asr_drivers': {
        'note': 'Blocks known vulnerable drivers used by rootkits (BYOVD attacks).',
        'risk': 'Old drivers and peripherals (audio, USB devices, emulators) on the block list may stop working.'},
    'asr_obfuscation': {
        'note': 'Blocks potentially obfuscated scripts often used to hide malicious code.',
        'risk': 'Legitimate obfuscated scripts (installers, deployment scripts) may be blocked.'},
    'uac_enable': {
        'note': 'Without UAC, programs run with full rights without confirmation: any bug or script immediately gets control of the system.',
        'risk': 'After enabling, Windows will ask for confirmation when starting programs as administrator; some old programs may need to be restarted as administrator.',
        'how_to': 'Control Panel → User Accounts → Change User Account Control settings; a reboot is required.'},
    'uac_prompt': {
        'note': 'Value 0 disables the confirmation prompt for administrators — programs elevate silently.',
        'risk': 'With value 5 the prompt is shown only for third-party programs, while Windows settings are applied without asking; option 2 always asks for confirmation.',
        'how_to': 'Control Panel → User Accounts → Change User Account Control settings.'},
    'uac_secure_desktop': {
        'note': 'A UAC prompt on the secure desktop cannot be mimicked by another application; without it the confirmation window can be spoofed.',
        'risk': 'The confirmation screen is dimmed, and Remote Desktop and some remote management tools may behave differently.',
        'how_to': 'Local Security Policy → Security Options → Local Policies → Security Options → “User Account Control: Behavior of the elevation prompt for administrators”.'},
}
