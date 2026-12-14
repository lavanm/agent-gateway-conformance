# Security policy

## Responsible use

agent-gateway-conformance sends attack traffic. Run it only against systems you own or have
explicit written permission to test, preferably test environments. It refuses to run unless
the configuration sets `authorized: true`, which records that you have that permission.

## Reporting vulnerabilities in this tool

Use [GitHub Security Advisories](https://github.com/lavanm/agent-gateway-conformance/security/advisories/new),
not public issues. You will get an acknowledgement within 5 business days.

If the suite finds a vulnerability in a third-party gateway product, report it to that
vendor through their disclosure process before discussing it publicly.
