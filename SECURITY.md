# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | yes |
| < 1.0 | no (pre-release) |

## Reporting a vulnerability

Open a private security advisory through GitHub
(*Security → Advisories → Report a vulnerability*) rather than a public issue.
Please include:

* the version (`apf --version`) and Python version,
* a minimal feed or profile that reproduces the problem,
* what you expected and what happened,
* any crash output (a traceback is ideal).

You can expect an acknowledgement within a few days and a fix or a documented
decision in the next release. Please do not include real environment data; the
examples in this repository are fictional and are usually enough to reproduce a
parser issue.

## Scope

In scope:

* crashes, hangs or unbounded memory use caused by a crafted feed or profile,
* bypassing validation in a way that silently changes analysis results,
* unintended file writes or reads outside the paths given on the command line,
* any network access — there should be none.

Out of scope:

* the accuracy of a posture export you supplied,
* findings you disagree with because of missing data (that is a feed problem),
* vulnerabilities in the environment being analysed,
* using the tool against environments you are not authorized to assess.

## Handling posture data

Reports contain account names, hostnames, share paths and exposures. Treat them
as confidential: the `.gitignore` excludes generated reports and local feeds, and
the repository ships only fictional examples. If you fork this project, keep that
discipline — publishing a SARIF file publishes your inventory.
