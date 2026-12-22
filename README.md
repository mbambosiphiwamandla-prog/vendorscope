# VendorScope

**Third-party access exposure, scored and evidenced.**

Inspired by the December 2026 South African vendor breaches: Old Mutual Rewards members were told their personal and rewards data was caught in an incident at AZOZA, an external provider supporting some of its rewards benefits, and the Information Regulator's own register shows the pattern repeating all year. The MIP Holdings case is the clearest one: intruders spent about three weeks inside a support platform holding live customer records for roughly 45 insurers, around 400 000 records in total. Nobody broke the insurer's own perimeter. The data left through a supplier.

VendorScope takes the thing every organisation already has, a vendor register, and asks three questions of it:

1. Which vendors can reach personal information, and how exposed is each one?
2. If one of them is breached, what has to happen, by when, and on which clause?
3. Which access should be switched off first, and can we prove it actually was?

It is a small, offline, standard-library Python tool. No network calls, no scanning, no credentials. Everything it knows comes from the register you give it, which is the honest limit of this kind of tool: it cannot tell you a vendor is lying, only that your own record of the vendor does not hold together.

**All data in `data/demo` is synthetic.** The organisation, the vendors, the people and the records are invented. Only the incident pattern and the law are real.

---

## Quick start

Python 3.8 or newer. Nothing to install.

```bash
python3 -m vendorscope demo
```

That runs the whole thing on the bundled register: scores ten vendors, drills a breach on the worst one, and prints the revocation plan. It writes nothing.

```bash
python3 -m vendorscope --help
python3 -m vendorscope --version
```

---

## The demo register

`data/demo/vendors.json` is a fictional health administrator, Umoya Health Administrators, with ten suppliers. Each one carries what it can reach, how it reaches it, and what the contract says.

| Vendor | What they do | Access | Records |
|---|---|---|---|
| Zola Rewards Services | rewards fulfilment and member support | support remote session, shared accounts | 420 000 |
| CloudHost ZA | hosting and backups | single sign-on | 900 000 |
| Sentinel Support Platform | shared service desk for four organisations | support remote session, shared accounts | 240 000 |
| LabLink Results Portal | pathology results portal for two labs | direct read replica | 150 000 |
| MailRelay EU BV | campaign email and CRM | nightly bulk export | 800 000 |
| Legacy Claims Bureau | claims assessment, contract ended | shared API key | 60 000 |
| Temba Analytics | analytics pilot, offboarding | bulk export | 20 000 |
| Kopano Print Bureau | printed statements | manual email per run | 12 000 |
| Vuka Wellness App | member wellbeing app | single sign-on | 30 000 |
| Setsomi Payroll | payroll | single sign-on | 5 000 |

Two of them are shared platforms: Sentinel holds three scheme administrators' data, LabLink holds two laboratories'. That detail is what makes the breach drill interesting, because a breach there is four notifications, not one.

---

## The audit

```bash
python3 -m vendorscope audit --inventory data/demo/vendors.json --policy data/demo/policy.json
```

```
10 vendors: 3 critical, 3 high, 3 medium, 1 low   mean score 60.8
25 findings: 11 P1, 13 P2, 1 P3   records in reach 2,637,000

SCORE  BAND      VENDOR                          ACCESS                          RECORDS  TOP FACTOR
  100  critical  Legacy Claims Bureau            shared API key                   60,000  Access still live after termination (25)
  100  critical  Zola Rewards Services (Pty) L…  vendor support remote sessi…    420,000  Access path: vendor support remote session (12)
   89  critical  Sentinel Support Platform       vendor support remote sessi…    240,000  Access path: vendor support remote session (12)
   61  high      LabLink Results Portal          direct read replica             150,000  Access path: direct read replica (18)
   56  high      MailRelay EU BV                 scheduled bulk export           800,000  Access path: scheduled bulk export (15)
   51  high      Vuka Wellness App               single sign-on / OAuth app       30,000  Special personal information in scope (POPIA s26-s27) (8)
   49  medium    Kopano Print Bureau             manual email of extracts         12,000  Special personal information in scope (POPIA s26-s27) (8)
   47  medium    CloudHost ZA (Pty) Ltd          single sign-on / OAuth app      900,000  Volume of records in reach (10)
```

Every finding is a fact about one vendor plus the clause it lands on:

```
F-001  P1  LabLink Results Portal: Large volume moves through an unattended path
      150,000 records on a direct read replica path, above the 100,000-record limit for unattended access.
      POPIA s19(1); POPIA s21(1); ISO 27001 A.5.14; NIST CSF PR.DS-05
```

Machine-readable output, for a pipeline or a ticket queue:

```bash
python3 -m vendorscope audit --format json > audit.json
python3 -m vendorscope audit --format sarif > vendorscope.sarif
python3 -m vendorscope audit --fail-on P1    # exit code 1 if anything P1 is open
```

---

## The breach drill

This is the part that earns its keep. Name a vendor and a discovery time:

```bash
python3 -m vendorscope blast --vendor sentinel-support --discovered 2026-12-18T09:00+02:00
```

```
Data in scope: financial, health, identity   (also reaches health, identity through fourth parties)
Records: 240,000 direct + 380,000 downstream = 620,000
Special personal information: yes

DOWNSTREAM CONTROLLERS
  Khanya Medical Scheme  180,000 records  (identity, health)
  Bokamoso Health Plan  120,000 records  (identity, health, financial)
  Tsela Benefits  80,000 records  (identity, financial)

OBLIGATIONS
  OB-1  Notify the Information Regulator
        due 2026-12-21T09:00+02:00   72h internal SLA   POPIA s22(1)(a) with s22(2)
  OB-2  Notify the affected data subjects in writing
        due 2026-12-21T09:00+02:00   72h internal SLA   POPIA s22(1)(b), s22(4), s22(5)
  OB-3  Get the written breach report from Sentinel Support Platform
        due 2026-12-21T09:00+02:00   72h agreed in the contract   POPIA s21(2)
  OB-6  Expect a direction to publicise the compromise
        POPIA s22(6)
```

Two things about those dates, because they are the easiest thing in a tool like this to get wrong:

- **POPIA has no fixed hour count.** Section 22(2) says "as soon as reasonably possible after the discovery of the compromise". The due date above is the organisation's own SLA, printed with its source, not a statutory deadline dressed up as one. The tool says so in the note attached to OB-1.
- **GDPR does have one.** Where the register says the organisation has EU data subjects, the drill adds Article 33 at exactly 72 hours and labels it statutory.

The drill also prints the ten-item notification checklist the Information Regulator's form actually asks for, each item tied to its subsection: consequences, measures taken, the recommendation to the data subject, the identity of the unauthorised person if known, the type and volume of information, the dates, the notification method, the reason for any delay, the responsible party's details, and the signed declaration.

---

## Revocation, and the evidence that it happened

```bash
python3 -m vendorscope revoke --state revocation-state.json
```

```
P1  Legacy Claims Bureau          Terminate all vendor access                     2
P1  Legacy Claims Bureau          Replace shared accounts with named ones         2
P1  Legacy Claims Bureau          Disable dormant accounts                        2
P1  Legacy Claims Bureau          Rotate the shared API key                       2
P1  Sentinel Support Platform     Disable dormant accounts                        3
...
nothing was changed: add --apply to record this plan
```

`--apply` records each item once in a state file, so a second run adds nothing:

```bash
python3 -m vendorscope revoke --state revocation-state.json --apply
# applied 10 new item(s); 0 were already recorded; 10 in the state file
```

And then the part most tools skip:

```bash
python3 -m vendorscope verify --state revocation-state.json
# 9 problem(s) in revocation-state.json:
#   - unconfirmed: Legacy Claims Bureau is recorded as revoked but the register still shows 2 account(s) enabled
#   - unconfirmed: Sentinel Support Platform is recorded with dormant accounts disabled but the register still shows 3
# exit code 1
```

That is not a bug. The record says the access was removed; the register still shows it there. Either the change never happened, or the register was never updated, and both mean the evidence does not match reality yet. Update the register and the same command goes quiet:

```bash
python3 -m vendorscope verify --state revocation-state.json
# verified: 10 item(s) applied, 0 still planned, nothing regressed
```

---

## The report

```bash
python3 -m vendorscope report --out vendorscope-report.html --vendor sentinel-support
```

One self-contained HTML file: no scripts, no external assets, prints cleanly. Summary cards, the vendor table worst first, every finding with its controls, the breach drill with obligations and checklist, and the revocation plan.

---

## How the score is built

Every score is the sum of named factors, capped at 100. `--format json` prints the whole sum, factor by factor, with the evidence that earned each point. There is no black box and no model.

| Factor | What it measures | Default weight |
|---|---|---|
| `data_sensitivity` | the categories the vendor can reach (health 18, biometric 20, children 20, credentials 16, financial 14, identity 10, location 6, employment 5, contact 4) | capped at 25 |
| `special_personal` | special personal information in scope (POPIA s26-s27) | 8 |
| `access_method` | read replica 18, bulk export 15, shared API key 14, support session 12, manual email 8, SSO 4 | capped at 18 |
| `shared_accounts` | accounts not tied to one person | 10 |
| `no_mfa` | MFA off where there is standing access to personal information | 12 |
| `dormant_accounts` | two points per dormant account | capped at 6 |
| `review_overdue` | access review past the policy limit | 6 |
| `no_dpa` | no s21 operator agreement | 15 |
| `slow_breach_notice` | no window agreed, or one longer than policy | 8 |
| `no_audit_rights` | no right to assess the vendor | 5 |
| `unapproved_subprocessors` | fourth parties never approved | 8 |
| `volume` | scale of records in reach, two points per order of magnitude | capped at 10 |
| `inherited_special` | reaches special personal information through a fourth party | 10 |
| `cross_border` | transborder transfer needing a s72 ground | 6 |
| `terminated_with_access` | access still live after the contract ended | 25 |

Weights live in the policy file, so the same register scores differently under a different risk appetite. That is deliberate: the weights are the organisation's judgement, and the tool should show them rather than hide them. Bands: 75+ critical, 50-74 high, 25-49 medium, below 25 low.

---

## Controls mapped

| Clause | What it requires | Where VendorScope uses it |
|---|---|---|
| POPIA s19 | appropriate, reasonable technical and organisational measures | findings on access hygiene, reviews, dormant accounts |
| POPIA s21 | operator processes only under the responsible party's authority, keeps it confidential, keeps s19 safeguards, and tells the responsible party immediately when compromised | operator agreement findings, OB-3 |
| POPIA s22 | notify the Regulator and the data subjects as soon as reasonably possible, in writing, with the s22(5) content | the whole breach drill and the ten-item checklist |
| POPIA s72 | transfer outside the Republic only on an adequacy or listed ground | cross-border factor, R9, OB-4 |
| ISO 27001 A.5.14, A.5.17, A.5.18, A.5.19, A.5.20, A.5.21, A.5.22, A.8.5 | supplier lifecycle, agreements, monitoring, access rights, authentication | controls attached to every finding |
| NIST CSF GV.SC, PR.AA, PR.DS | supply chain risk management, identity, data security | controls attached to every finding |

Section text was checked against the Act and against the Information Regulator's published guidance on completing a s22 notification.

---

## What this tool does not do

- It does not scan, probe, or contact a vendor. There is no network code in it at all.
- It does not verify that the register is true. It tests whether the register is internally consistent, and it says which claim each finding rests on.
- It is not legal advice. The clause references point at the duty; the organisation's information officer decides.
- It has no vendor security ratings, no CVE feed and no threat intelligence. Those are different tools, and stale ratings are worse than none.
- It does not delete or change any access. `--apply` records what a human did, and `verify` is what keeps that record honest.

---

## Tests

```bash
python3 -m unittest discover -s tests -t .
# Ran 176 tests ... OK

python3 -m vendorscope harness
# 16/16 scenarios passed
```

The unit tests cover the schema, every scoring factor and its cap, every rule and its priority, the subprocessor graph (including cycles), the deadline arithmetic, the revocation state file and its idempotency, and the three renderers.

The harness is separate from the unit tests on purpose. Each of its 16 scenarios builds a small register, runs the real pipeline, and then checks the resulting data structures rather than the printed output: a clean register stays clean, shared accounts without MFA escalate, a terminated vendor's live access is caught and planned for revocation, special personal information escalates dormant-account findings, an unapproved subprocessor passes special data up the chain, a missing operator agreement scores, a slow breach window is caught, the breach drill totals downstream records and dates its obligations, GDPR lands at exactly 72 hours, a custom SLA moves the deadline, `--apply` twice adds nothing the second time, `verify` passes once the register catches up and fails while it has not, the HTML report carries every finding, SARIF keeps one rule entry per rule, and a circular subprocessor register terminates instead of hanging.

---

## Layout

```
vendorscope/
  model.py        schema, loading, validation
  graph.py        subprocessor closure and cycle detection
  scoring.py      factors, caps, bands
  policy.py       the twelve rules and their controls
  obligations.py  breach drill, deadlines, s22 checklist
  revoke.py       plan, state file, verification
  report.py       text, JSON, SARIF, HTML
  cli.py          the command line
  harness.py      the 16 scenarios
data/demo/        the synthetic register and policy
tests/            the unit tests
```

---

## Built with AI assistance

This is a learning project: I designed it, chose the rules, the weights and the obligations, and built it with AI assistance. It runs on synthetic data and makes no claims about any real organisation's security.

Prior art it leans on, credited properly: [CISO Assistant](https://github.com/intuitem/ciso-assistant-community) for the third-party assessment workflow and control mapping, the [Information Regulator's s22 notification guidance](https://inforegulator.org.za/wp-content/uploads/2020/07/Guidelines-on-completing-a-Security-Compromise-Notification-ito-Section-22-POPIA.pdf) for the checklist, and the reporting work of Sipho Mabena at The Citizen for the MIP Holdings figures.

## Licence

MIT. See `LICENSE`.
