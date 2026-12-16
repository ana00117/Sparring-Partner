# Invoicely

A small multi-tenant invoicing API used as the sparring target. Each tenant sees only its own invoices.

## Local setup

1. Create a virtual environment and install FastAPI.
2. Run the tests with `python -m pytest`.
3. Start the API with `uvicorn "invoicely.app:create_app" --factory` after setting a database path in your own launcher.
