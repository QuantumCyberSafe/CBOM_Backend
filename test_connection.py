
import logging
import sys

from azure_app_insights_helper import AzureAppInsightsHelper

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s %(name)s: %(message)s",
)

logging.getLogger("azure").setLevel(logging.WARNING)

QUERIES = {
    "workspace reachable": "print status = 'connected', now = now()",
    "recent requests": "AppRequests | take 5",
}


def main() -> int:
    helper = None
    ok = True

    try:
        helper = AzureAppInsightsHelper()

        for name, kql in QUERIES.items():
            print(f"\n=== {name}: {kql}")

            try:
                df = helper.execute_query(kql, days=1)
                print(f"rows: {len(df)}")
                print(df.head().to_string() if not df.empty else "(no rows)")

            except Exception as ex:
                ok = False
                print(f"FAILED: {type(ex).__name__}: {ex}")

    except Exception as ex:
        print(f"CONNECTION FAILED: {type(ex).__name__}: {ex}")
        ok = False

    finally:
        if helper is not None:
            helper.close()

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
