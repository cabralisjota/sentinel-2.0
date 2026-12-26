import json
import getpass
import urllib.request
import urllib.error

url = input("Elasticsearch endpoint: ").strip().rstrip("/")

if not url.startswith("https://"):
    raise SystemExit("HTTPS required")

key = getpass.getpass("API key: ").strip()

print("\nSENTINEL ES|QL THREAT HUNTER")
print("Enter a query or type exit")

while True:

    query = input("\nESQL> ").strip()

    if query.lower() == "exit":
        break

    if not query:
        continue

    request = urllib.request.Request(
        url + "/_query",
        data=json.dumps({"query": query}).encode(),
        method="POST",
        headers={
            "Authorization": "ApiKey " + key,
            "Content-Type": "application/json"
        }
    )

    try:
        with urllib.request.urlopen(
            request, timeout=60
        ) as response:

            result = json.load(response)

            columns = [
                c["name"] for c in result["columns"]
            ]

            print(" | ".join(columns))
            print("-" * 50)

            for row in result["values"]:
                print(" | ".join(map(str, row)))

            print("\nRows:", len(result["values"]))
            print("Time:", result.get("took"), "ms")
            print("Partial:", result.get("is_partial"))

    except urllib.error.HTTPError as error:
        print(error.read().decode())

    except urllib.error.URLError as error:
        print(error.reason)
