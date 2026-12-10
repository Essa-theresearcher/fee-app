# Digital Bridge Fee Tracker

A hosted web app (Node.js + SQLite). Works on any phone or computer; everyone sees the same live data.

## Logins
| Role | Can do |
|---|---|
| **Admin** | Everything: Dashboard totals, all payments, edit/delete payments, change fees, export CSV, backup, create/delete logins, reset passwords |
| **Receptionist** | Search students, record payments, add students, set Active / Inactive / Left, see each student's balance and history. No dashboard or school totals, no deleting/editing payments, no fee changes, no user management |

On the first start the app imports your 176 students and 215 payments and creates two logins: `admin` and `reception`.
Set their passwords with environment variables `ADMIN_PASSWORD` and `RECEPTION_PASSWORD`
(otherwise random passwords are printed once in the server log). Change or add logins in the Users tab.

## Run on your computer
    npm install
    ADMIN_PASSWORD=choose-a-strong-one RECEPTION_PASSWORD=another npm start
    # open http://localhost:3000

## Host it (needs HTTPS and a persistent disk)
Your data lives in one file: DATA_DIR/fees.db. The host must keep that folder between restarts.
- Render / Railway / Fly.io: deploy this folder (or the Dockerfile), attach a persistent disk mounted at /data,
  and set DATA_DIR=/data, COOKIE_SECURE=true, ADMIN_PASSWORD, RECEPTION_PASSWORD.
- VPS: npm install, run with pm2 or systemd behind Nginx/Caddy with HTTPS, set the same variables.
- Take a backup regularly: Users tab, then Download backup.

## Security notes
Passwords are hashed (scrypt); sessions are httpOnly cookies that expire after 12 hours; login is rate-limited;
admin-only actions are enforced on the server. Always serve over HTTPS and use strong passwords.
Receptionists can still see each student's own payment history (they need it at the desk), so school totals are
hidden but could be added up by hand.
