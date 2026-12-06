# CP317-A-Group-Project

ScamShield is our CP317-A project. You can use it to check a suspicious message, look through a public
database of scams people have reported, report new ones, and see what happened to your reports.

## How to run locally

You need Go 1.22 or newer and PostgreSQL 14 or newer. Postgres also needs the `pgcrypto` and `pg_trgm`
extensions, but those come with the normal `postgresql-contrib` package.

Note: Make sure you downloaded the main branch of our projetc when you run it.

```bash
# 1. Make the database, load the tables (including the Alerts ones) and add the demo accounts.
#    Run these in this order
createdb scamshield
psql -d scamshield -v ON_ERROR_STOP=1 -f db/ScamShield_db.sql
psql -d scamshield -v ON_ERROR_STOP=1 -f db/alerts.sql
psql -d scamshield -v ON_ERROR_STOP=1 -f dev_seed.sql

# 2. Start the server (it runs the website and the /api part)
DATABASE_URL="postgres://localhost/scamshield" go run ./cmd/scamshield

# 3. Open http://localhost:8080
```

Demo accounts (these come from `dev_seed.sql` and are only for testing):

| Email                 | Password      | Role      |
| --------------------- | ------------- | --------- |
| `alice@example.com`   | `password123` | user      |
| `mod@example.com`     | `password123` | moderator |
| `analyst@example.com` | `password123` | analyst   |

You don't need to sign in to use the Home scanner (paste in a message or link and it gives you a
risk score, no database needed), search the public Database, or look at Recurring Senders.
You have to sign in for everything else.

To try it out, sign in as Alice and submit a few reports. Then sign in as the moderator and approve,
reject or merge them in Moderate. Alice's My Reports page shows the status of each report, and
the Approved and Merged ones link to the public report in the Database.

For alerts, sign in, go to Alerts, pick the topics or keywords you want and save. When a moderator
approves a report that matches, you'll get an alert. It won't give you alerts for reports that were
approved before you saved your settings.

To export analytics, sign in as the analyst, go to Analytics, pick a reporting period and click
Download CSV. The file has the number of approved submissions for that date range (in UTC), a total,
a breakdown by category and daily counts. It only has counts, nothing about who sent what.

## Layout

- `public/`: the website (it's one page, with routes like `#database` and `#analyst`)
- `cmd/scamshield`: the web server
- `internal/server`: the JSON API (login, reports, My Reports, moderation)
- `internal/reportstatus`: report IDs and the rules for Pending / Approved / Rejected / Merged
- `internal/redact`: hides personal details in reports people submit
- `internal/rules`: the scam scoring rules used by the Home scanner (`POST /api/scan`)
- `db/ScamShield_db.sql`: the database schema
- `db/alerts.sql`: the alert tables and trigger
- `dev_seed.sql`: the demo accounts
- `api/index.go`: the Vercel version of the server (not used when you run `go run ./cmd/scamshield`)
- `cmd/local`: checks the scoring rules from the command line (`go run ./cmd/local`)