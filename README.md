# Meridian Expenses — Node.js / Express

Issued for **CCT PGDip Cybersecurity (Sep 2026 intake)**, Secure Programming and Scripting, **CA1 (40%)**.
Used also for the **CA2 (60%) since it was allowed to use it**

> ## ⚠️ This application is deliberately insecure
> It is a teaching artefact. It contains multiple serious, exploitable security
> defects **on purpose**. Do not deploy it, do not put it on a public network,
> and do not reuse any of this code in real work.
>
> It binds to **127.0.0.1 only**. Keep it that way.
>
> All data in it is fabricated. No real person, account or payment appears here.

## What it is

A small staff expense-claim portal: staff sign in, submit claims, view their own
claims and download receipts. Finance and admin roles exist. It is about the size
of a real internal tool that nobody security-reviewed.

## Running it

```
npm install
npm run seed            # creates expenses.db and sample receipts
npm start               # http://127.0.0.1:3000
```

Sample accounts (the passwords are weak on purpose):

| Username | Password | Role |
|---|---|---|
| `jdoe` | `password1` | staff |
| `rsmith` | `letmein` | staff |
| `achen` | `Summer2026` | finance |
| `admin` | `admin` | admin |

## What has been changed since the CA1

This repo has been updated, the main branch has the issues that were found on CA1.
The vulnerable branch has also been updated, it includes all the fixes of the main branch,
but an IDOR vulnerability has been introduced. This to demonstrate that the github action pipeline works as expected.




