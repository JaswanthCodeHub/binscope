"""Allow executing BinScope as `python -m binscope`."""

from binscope.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
