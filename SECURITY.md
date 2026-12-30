# Security policy

## Reporting a vulnerability

Please do not report a security problem in a public issue, discussion or pull request: those are visible to everyone
before a fix exists.

Report it through GitHub's private vulnerability reporting instead: on this repository's page, open the
**Security and quality** tab (on some pages it is called **Security**) and choose **Report a vulnerability**. Only you
and the maintainers of this repository see the report. When a fix ships, the report can become a published security
advisory. GitHub describes the steps in
[Privately reporting a security vulnerability](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability).

## What helps us

- what an attacker gains, and under which conditions;
- the smallest steps that show it;
- the commit or release you tested;
- whether the problem is already known anywhere in public.

## Scope

This repository: the settings of Keycloak it holds (realm, sign-in flows, compose file, theme) and its
instructions. A problem in
Keycloak itself goes to its maintainers (https://www.keycloak.org/security); tell us as well when these settings make it worse.

## Supported versions

Only the latest release receives security fixes. A version is released when its signed tag `v<version>` is in this
repository.
