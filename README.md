# SF Sharing Analyzer

A free, read-only web app that connects to any Salesforce org via OAuth and runs a comprehensive sharing and visibility architecture review — covering every layer of the Salesforce sharing model from OWD through Apex managed sharing.

**Live App:** https://sf-sharing-analyzer-production.up.railway.app

## What It Does

Produces two outputs in a single assessment run:

- **Findings Dashboard** — Critical / High / Medium / Low findings with drill-down to affected users, objects, and rules
- **Current State Inventory** — Full OWD table, sharing rule counts by object, team feature status, permission bypass summary, territory model stats

## Assessment Categories

| Category | Checks |
|---|---|
| OWD Analysis | 11 |
| Role Hierarchy | 8 |
| Territory Management | 5 |
| Sharing Rules | 13 |
| Manual Sharing | 9 |
| Apex Sharing | 16 |
| Flow & Automation Sharing | 6 |
| Record Teams | 3 |
| Groups & Queues | 9 |
| Permission Bypasses | 29 |
| Implicit Sharing | 4 |
| External & Guest Access | 23 |
| User Sharing | 6 |
| **Total** | **138** |

## Key Findings This Tool Surfaces

- Objects with Public Read/Write internal or external OWD — including sensitive objects like Case, Opportunity, and Lead
- Child objects set to Controlled by Parent where the parent OWD is Private — implicit sharing dependency
- Users with View All Data or Modify All Data — detected via **both profile and permission set grants**
- Percentage of active users who bypass sharing entirely — flags orgs where sharing provides little real access control
- Apex classes running without sharing enforcement — complete inventory with class names
- Apex-managed share record volumes per object, and zombie sharing reasons with no active Apex class
- Sharing rules targeting All Internal Users — org-wide visibility grants that negate Private OWD
- Redundant sharing rules on objects where OWD is already Public Read/Write
- Manual sharing volume per object — compensating pattern detection (Private OWD + high manual shares)
- Role hierarchy depth, breadth, and empty roles
- Territory 2.0 model health — empty territories, users in 50+ territories, hard-coded IDs in rules
- Implicit sharing chains — Contact/Case controlled by Account parent
- External OWD exposure — objects accessible to guest and portal users, HVPU sharing sets
- Case teams active on a Private Case OWD — architectural dependency flag
- Queues on objects where OWD is already Public (ownership provides no access control)

## Stack

- React 18 + TypeScript (Create React App)
- Express (Node 20) + jsforce v1
- jsPDF + jspdf-autotable (PDF export)
- xlsx (Excel export)
- Deployed on Railway

## Setup

### Option A — External Client App (Spring '25+ Orgs)

In Setup → External Client Apps → New External Client App:

- **OAuth Scopes:** `api`, `refresh_token`, `offline_access`
- **Callback URL:** `https://sf-sharing-analyzer-production.up.railway.app/auth/callback`
- No wait time required after saving

### Option B — Connected App (All Orgs)

In Setup → App Manager → New Connected App:

- **OAuth Scopes:** `api`, `refresh_token`, `offline_access`
- **Callback URL:** `https://sf-sharing-analyzer-production.up.railway.app/auth/callback`
- Wait 2–10 minutes after saving before connecting

### Run Locally

```bash
npm install
npm run dev
```

Opens React on `http://localhost:3000`, Express on `http://localhost:3001`.

### Environment Variables

| Variable | Required | Description |
|---|---|---|
| `SESSION_SECRET` | Yes | Random string for session signing |
| `GEMINI_API_KEY` | No | Enables AI chat panel |
| `GROQ_API_KEY` | No | Alternative AI provider |

## What's New

### November–December 2026 (138 checks)
- Added **User Sharing** category (6 checks): user sharing model enabled detection, user visibility settings, portal user sharing exposure, sharing set coverage gaps, external OWD on User object, and high external user counts without sharing controls
- Added **Flow & Automation Sharing** category (6 checks): record-triggered flows running in system context on Private OWD objects, flows with DML on sharing-sensitive objects without explicit sharing enforcement, Process Builder (legacy) still active on Private OWD objects
- Added 4 portal-user/Aura accuracy-improved checks to External & Guest Access: Aura component guest access, portal user role hierarchy gaps, Experience Cloud guest profile OWD bypass, sharing set on objects with conflicting OWD
- Added 13 Aura/Experience Cloud checks across OWD Analysis, Permission Bypasses, External & Guest Access: @AuraEnabled without sharing, guest user @AuraEnabled exposure, Aura on inactive sites, Knowledge/file guest visibility, login IP restrictions for portal profiles
- Added 11 guest access and @AuraEnabled sharing checks ported from Tech Debt Assessor
- Bug fixes: two silent-finding bugs resolved in post-deploy audit (external-access endpoint missing closing bracket; two checks not pushing findings to results array)

### October 2026 (71 checks)
- Added 7 new checks from Salesforce Winter '27 Best Practices (Abbott Laboratories edition):
  - **Sharing Rules:** Scoping rules inventory — confirm not used as sole security boundary
  - **Manual Sharing:** Manual shares on Public Read/Write OWD objects (redundant — grants no additional access)
  - **Permission Bypasses:** Customize Application permission holders; no expiring permission set assignments; no User Access Policies defined
  - **External & Guest Access:** Criteria-based sharing rules targeting guest users (unauthenticated internet access)

### October 2026 (64 checks)
- Added 12 new checks from Salesforce Winter '27 Sharing & Visibility Best Practices:
  - **Apex Sharing:** Classes with no sharing declaration (defaults to without-sharing behavior)
  - **Sharing Rules:** Per-object proximity to 300-rule and 50 criteria-rule platform limits; restriction rules inventory
  - **Permission Bypasses:** No Permission Set Groups defined; Author Apex / Manage Users permission holders
  - **Groups & Queues:** Queues with DoesIncludeBosses on Private OWD objects; nested public groups

### October 2026 (52 checks)
- Added 13 checks to complete original scope: OWD chain confusion, territory users in 50+ territories, hard-coded territory rule IDs, redundant sharing rules on Public OWD objects, Private OWD + high manual shares compensating pattern, Apex share volume per object/reason, zombie Apex sharing reasons, case teams with Private Case OWD, queues on Public OWD objects, >5% bypass threshold, permission set vs profile bypass breakdown, HVPU sharing sets
- Login page "What's Covered" now expands per category to show individual check titles with severity indicators
- Added External Client App setup instructions for Spring '25+ orgs
- Added disclaimer footer

### October 2026 (initial release — 40 checks)
- Initial release across 11 categories
- Permission bypass detection covers both profile and permission set grants
- Current State Inventory tab with full OWD table and sharing rule catalog
- Remediation Roadmap export with 4 phases prioritized by risk and effort

## Related

- [SF Tech Debt Assessor](https://github.com/sbilgram-lgtm/sf-tech-debt-assessor) — 481-check Salesforce org health assessment across 25 categories
