# Keeping secrets out of code

- Never put passwords, PINs, access codes or service/secret keys in HTML, JS or .gs files. Anything in this repo is visible to anyone who can see it.
- Apps Script: store secrets in Project Settings > Script Properties (e.g. `USERS`, `TOKEN_SECRET`), never in the code.
- Supabase: only the publishable (anon) key may appear in front-end code, and only with Row Level Security ON for every table and storage bucket. Never commit a `service_role` key.
- If a secret was ever committed, change it. Deleting it from the latest file does not remove it from git history.
