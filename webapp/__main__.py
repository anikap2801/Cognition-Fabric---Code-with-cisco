"""Entry point so ``python -m webapp`` launches the live demo server."""

from webapp.server import main

if __name__ == "__main__":
    raise SystemExit(main())
