# Contributing to DEFAULT BANK

## Ground rules

1. This project is **defensive only**. Contributions that add offensive capability, credential
   theft, phishing delivery, exploitation, malware, evasion or retaliation will be rejected.
2. Test only against systems you own or have explicit written authorisation to test.
3. Never commit real customer data, bank credentials, card numbers, PINs, OTPs, secrets or
   `.env` files.
4. Do not fabricate detection metrics, test results or benchmark numbers.

## Development setup

```bash
python -m venv .venv
python -m pip install -r backend/requirements.txt
cd frontend && npm install && cd ..
```

Run the backend and console with `scripts/dev_backend.sh` and `scripts/dev_frontend.sh`.

## Tests

```bash
scripts/test.sh
cd frontend && npm run build
```

Add tests for new detection rules, API routes and security behaviour. Keep tests deterministic
and offline.

## Code style

- Python 3.12, type hints where practical, small modules with clear responsibilities.
- Keep detection rules deterministic and explainable (return factors, not just a score).
- New event categories must be added to `app/events/constants.py`.
- New rules must be registered in `app/detection/rules.py` and documented in the README table.
- Frontend: TypeScript, functional components, reuse `components/ui.tsx`.

## Database changes

After model changes, generate a migration:

```bash
cd backend
python -m alembic revision --autogenerate -m "describe change"
python -m alembic upgrade head
```

Include the migration in your pull request.

## Commit messages

Short and factual, for example:

- `Add TX-006 rapid drain rule and test`
- `Fix audit export CSV escaping`
- `Document backup restore test limitations`
