# Wardfix SDK for Python

Licenses, offline passes, signed updates and security notices for the programs you ship, with a Wardfix license server.

```
pip install wardfix-sdk
```

Your product's public values are on its *Overview* tab in the Wardfix dashboard: download them as `sdk-config.json` and ship
that file with your program. None of them is secret.

```python
import json
import wardfix_sdk

with open("sdk-config.json", encoding="utf-8") as f:
    client = wardfix_sdk.Client(json.load(f), version="1.0.0")
```

The download on the product's page is this same file with the values already filled in; you need one or the other.
Every method is described in the README of the source repository:
https://github.com/imlittledoo/wardfix-sdks/tree/main/sdk/python

Tested with Python 3.12 and 3.13 on Windows 11. Python 3.9, Linux and macOS have not been run yet.
