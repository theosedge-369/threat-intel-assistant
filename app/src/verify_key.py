"""Step 0.4 Anthropic-key verification.

Reads ANTHROPIC_API_KEY from the environment, queries /v1/models, and prints
which Claude models the key has access to. Never prints the key value.
"""
import os
import sys


def main() -> int:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        print("ANTHROPIC_API_KEY is not set in the environment.", file=sys.stderr)
        return 1

    try:
        import anthropic
    except ImportError as exc:
        print(f"anthropic SDK import failed: {exc}", file=sys.stderr)
        return 1

    client = anthropic.Anthropic(api_key=key)
    try:
        page = client.models.list(limit=50)
    except anthropic.APIError as exc:
        print(f"API error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    models = list(page)
    if not models:
        print("No models returned for this key.", file=sys.stderr)
        return 1

    print(f"Anthropic API key OK — {len(models)} model(s) accessible:")
    for m in models:
        display = getattr(m, "display_name", None) or ""
        print(f"  - {m.id}  {display}".rstrip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
