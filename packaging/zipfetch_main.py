"""Entry point for standalone builds (PyInstaller): `zipfetch.exe` with no Python needed."""

from zipfetch.cli import main

raise SystemExit(main())
